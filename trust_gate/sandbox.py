"""Test-run an MCP server inside a BoxLite micro-VM and read its tool surface.

Spec forms:
  npm:@scope/name[@version][#arg1,arg2]   -> node:24-slim, `npm install -g`, then `npx -y`
  pypi:name[==version][#command,arg1]     -> python:3.12-slim, `pip install`, command defaults to the name
  dir:path/to/server[#entry.js]           -> local folder mounted read-only, run with node (or python for .py),
                                             with the guest network removed entirely

Network policy: registry packages get outbound access to their package registry only
(BoxLite `allow_net`); local folders get no network at all (`mode="disabled"`).
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

NODE_IMAGE = "node:24-slim"  # current MCP packages need node >=24; on 22 npm silently picks an old version
PYTHON_IMAGE = "python:3.12-slim"
NPM_HOSTS = ["registry.npmjs.org"]
PYPI_HOSTS = ["pypi.org", "files.pythonhosted.org"]
GUEST_SRC = "/opt/trustgate/src"

INSTALL_TIMEOUT_S = 240
PROBE_TIMEOUT_S = 90


@dataclass
class PackageSpec:
    kind: str  # npm | pypi | dir
    name: str  # package name (with optional version) or host path
    args: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, spec: str) -> "PackageSpec":
        spec = spec.strip()
        body, _, extra = spec.partition("#")
        args = [a for a in extra.split(",") if a] if extra else []
        if body.startswith("npm:"):
            return cls("npm", body[4:], args)
        if body.startswith("pypi:"):
            return cls("pypi", body[5:], args)
        if body.startswith("dir:"):
            return cls("dir", body[4:], args)
        if body.startswith("@") or "/" not in body:
            return cls("npm", body, args)  # bare names default to npm, like npx
        raise ValueError(f"unknown package spec: {spec}")

    @property
    def registry_ref(self) -> str | None:
        """npm:name or pypi:name without a version, as Wellknown records it."""
        if self.kind == "npm":
            n = self.name
            at = n.rfind("@")
            return f"npm:{n[:at] if at > 0 else n}"
        if self.kind == "pypi":
            return "pypi:" + self.name.split("==")[0].split(">=")[0].split("[")[0]
        return None

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}" + (f"#{','.join(self.args)}" if self.args else "")


@dataclass
class Plan:
    image: str
    install: list[str] | None  # command run before probing, or None
    server: list[str]  # MCP server command (stdio)
    driver: str  # "js" or "py"
    allow_net: list[str] | None  # None = network removed
    volumes: list[tuple[str, str, bool]] = field(default_factory=list)


def plan_for(spec: PackageSpec) -> Plan:
    if spec.kind == "npm":
        return Plan(
            image=NODE_IMAGE,
            install=["npm", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", spec.name],
            server=["npx", "-y", spec.name, *spec.args],
            driver="js",
            allow_net=NPM_HOSTS,
        )
    if spec.kind == "pypi":
        base = spec.name.split("==")[0].split(">=")[0].split("[")[0]
        cmd = spec.args or [base]
        return Plan(
            image=PYTHON_IMAGE,
            install=["pip", "install", "--no-cache-dir", "--disable-pip-version-check", "-q", spec.name],
            server=cmd,
            driver="py",
            allow_net=PYPI_HOSTS,
        )
    if spec.kind == "dir":
        host = str(Path(spec.name).resolve())
        entry = spec.args[0] if spec.args else "index.js"
        is_py = entry.endswith(".py")
        return Plan(
            image=PYTHON_IMAGE if is_py else NODE_IMAGE,
            install=None,
            server=["python" if is_py else "node", f"{GUEST_SRC}/{entry}", *spec.args[1:]],
            driver="py" if is_py else "js",
            allow_net=None,
            volumes=[(host, GUEST_SRC, True)],
        )
    raise ValueError(spec.kind)


def bare_name(spec: PackageSpec) -> str:
    """Package name without a version: '@scope/name@1.2' -> '@scope/name', 'x==1.0' -> 'x'."""
    if spec.kind == "npm":
        at = spec.name.rfind("@")
        return spec.name[:at] if at > 0 else spec.name
    if spec.kind == "pypi":
        return spec.name.split("==")[0].split(">=")[0].split("[")[0]
    return spec.name


def version_query(spec: PackageSpec) -> list[str] | None:
    if spec.kind == "npm":
        # Read the installed package.json directly (npm ls can report a nested or stale version).
        js = ("const r=require('child_process').execFileSync('npm',['root','-g']).toString().trim();"
              "console.log(require(r+'/'+process.argv[process.argv.length-1]+'/package.json').version)")
        return ["node", "-e", js, bare_name(spec)]
    if spec.kind == "pypi":
        return ["pip", "show", bare_name(spec)]
    return None


def parse_version(spec: PackageSpec, out: str) -> str | None:
    try:
        if spec.kind == "npm":
            v = out.strip().splitlines()[-1].strip() if out.strip() else ""
            return v or None
        if spec.kind == "pypi":
            for line in out.splitlines():
                if line.startswith("Version:"):
                    return line.split(":", 1)[1].strip()
    except (ValueError, KeyError, TypeError):
        return None
    return None


def local_dir_version(spec: PackageSpec) -> str:
    pkg = Path(spec.name) / "package.json"
    try:
        return json.loads(pkg.read_text(encoding="utf-8")).get("version") or "local"
    except (OSError, ValueError):
        return "local"


def driver_source(kind: str) -> str:
    name = "mcp_probe.js" if kind == "js" else "mcp_probe.py"
    return resources.files("trust_gate.drivers").joinpath(name).read_text(encoding="utf-8")


def parse_probe_output(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        if line.startswith("TRUSTGATE_RESULT "):
            return json.loads(line[len("TRUSTGATE_RESULT "):])
    return {"ok": False, "tools": [], "error": "probe printed no result", "stdout_tail": stdout[-2000:]}


def _network_spec(boxlite: Any, allow_net: list[str] | None) -> tuple[Any, str]:
    """Build BoxLite's NetworkSpec; fall back to the default network if this BoxLite lacks it."""
    try:
        if allow_net is None:
            spec = boxlite.NetworkSpec(outbound=boxlite.OutboundNetworkSpec(mode="disabled"))
            return spec, "disabled (no guest network interface)"
        spec = boxlite.NetworkSpec(outbound=boxlite.OutboundNetworkSpec(mode="enabled", allow_net=list(allow_net)))
        return spec, "outbound allow-list: " + ", ".join(allow_net)
    except Exception as e:  # older/newer API shape
        return None, f"default network (could not build NetworkSpec: {type(e).__name__}: {e})"


async def run_in_box(spec: PackageSpec | str, probe_timeout_s: int = PROBE_TIMEOUT_S) -> dict[str, Any]:
    """Install and start the server in a fresh micro-VM, then list its tools."""
    import boxlite  # Linux (KVM) or Apple Silicon only

    spec = PackageSpec.parse(spec) if isinstance(spec, str) else spec
    plan = plan_for(spec)
    network, network_note = _network_spec(boxlite, plan.allow_net)
    opts: dict[str, Any] = {"image": plan.image}
    if network is not None:
        opts["network"] = network
    if plan.volumes:
        opts["volumes"] = plan.volumes
    report: dict[str, Any] = {
        "spec": str(spec),
        "sandbox": "boxlite",
        "boxlite_version": getattr(boxlite, "__version__", "unknown"),
        "image": plan.image,
        "network": network_note,
        "server_command": plan.server,
    }
    try:
        box_cm = boxlite.SimpleBox(**opts)
    except TypeError as e:
        opts.pop("network", None)
        report["network"] = f"default network (SimpleBox rejected network option: {e})"
        box_cm = boxlite.SimpleBox(**opts)
    async with box_cm as box:
        if plan.install:
            r = await box.exec(*plan.install, timeout=INSTALL_TIMEOUT_S)
            report["install"] = {"exit_code": r.exit_code, "stderr_tail": (r.stderr or "")[-3000:]}
            if r.exit_code != 0:
                report["probe"] = {"ok": False, "tools": [], "error": f"install failed with exit code {r.exit_code}"}
                return report
            vq = version_query(spec)
            if vq:
                v = await box.exec(*vq, timeout=60)
                report["resolved_version"] = parse_version(spec, v.stdout or "")
        else:
            report["resolved_version"] = local_dir_version(spec)
        runner = ["node", "-e"] if plan.driver == "js" else ["python", "-c"]
        r = await box.exec(
            *runner, driver_source(plan.driver), json.dumps(plan.server),
            env={"PROBE_TIMEOUT_MS": str(probe_timeout_s * 1000)},
            timeout=probe_timeout_s + 30,
        )
        report["probe"] = parse_probe_output(r.stdout or "")
        report["probe"]["exit_code"] = r.exit_code
    return report


def run_local(spec: PackageSpec | str, probe_timeout_s: int = PROBE_TIMEOUT_S) -> dict[str, Any]:
    """Developer-only: same probe on this machine with NO isolation. Never use it on untrusted code."""
    spec = PackageSpec.parse(spec) if isinstance(spec, str) else spec
    plan = plan_for(spec)
    server = list(plan.server)
    if spec.kind == "dir":
        server[1] = str(Path(spec.name).resolve() / (spec.args[0] if spec.args else "index.js"))
    runner = ["node", "-e"] if plan.driver == "js" else [sys.executable, "-c"]
    if os.name == "nt" and server[0] in ("npx", "npm"):
        server[0] += ".cmd"
    env = dict(os.environ, PROBE_TIMEOUT_MS=str(probe_timeout_s * 1000))
    p = subprocess.run([*runner, driver_source(plan.driver), json.dumps(server)], capture_output=True, text=True,
                       env=env, timeout=probe_timeout_s + 60, encoding="utf-8")
    return {"spec": str(spec), "sandbox": "none (local, unsafe)", "network": "host network", "server_command": server,
            "resolved_version": local_dir_version(spec) if spec.kind == "dir" else None,
            "probe": parse_probe_output(p.stdout)}


def run(spec: PackageSpec | str, local: bool = False) -> dict[str, Any]:
    return run_local(spec) if local else asyncio.run(run_in_box(spec))
