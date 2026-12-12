"""Test-run an MCP server inside a BoxLite micro-VM and read its tool surface.

Spec forms:
  npm:@scope/name[@version][#arg1,arg2]   -> node:24-slim, `npm install --prefix /work`, run its bin with node
  pypi:name[==version][#command,arg1]     -> python:3.12-slim, `pip install --target /work`, command defaults to the name
  dir:path/to/server[#entry.js]           -> local folder mounted read-only, run with node (or python for .py),
                                             with the guest network removed entirely

Network policy: registry packages are installed and run once with outbound access to their package
registry only (BoxLite `allow_net`), then run a second time from the same files in a new box with the
guest network removed (`mode="disabled"`), so the two tool surfaces can be compared. Local folders only
ever run with no network.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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


_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*(?:@[A-Za-z0-9._+-]+)?$")
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:==[A-Za-z0-9._+!-]+)?$")


def _check_npm(name: str) -> str:
    """npm package names only: no leading '-', no URLs, no option-looking text (stops option injection into npx)."""
    if not _NPM_NAME.match(name):
        raise ValueError(f"not a valid npm package name: {name!r}")
    return name


def _check_pypi(name: str) -> str:
    if not _PYPI_NAME.match(name):
        raise ValueError(f"not a valid PyPI package name: {name!r}")
    return name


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
            return cls("npm", _check_npm(body[4:]), args)
        if body.startswith("pypi:"):
            return cls("pypi", _check_pypi(body[5:]), args)
        if body.startswith("dir:"):
            return cls("dir", body[4:], args)
        if body.startswith("remote:"):
            body = body[7:]
        if body.startswith(("https://", "http://")):
            return cls("remote", body, [])
        if body.startswith("@") or "/" not in body:
            return cls("npm", _check_npm(body), args)  # bare names default to npm, like npx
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
        if self.kind == "remote":
            return self.name
        return f"{self.kind}:{self.name}" + (f"#{','.join(self.args)}" if self.args else "")


@dataclass
class Plan:
    image: str
    install: list[str] | None  # command run before probing, or None
    server: list[str]  # MCP server command (stdio)
    driver: str  # "js" or "py"
    allow_net: list[str] | None  # None = network removed
    volumes: list[tuple[str, str, bool]] = field(default_factory=list)
    resolve: list[str] | None = None  # prints {"version", "bin"} after install
    env: dict[str, str] = field(default_factory=dict)


WORK = "/work"

NPM_RESOLVE_JS = (
    "const name=process.argv[process.argv.length-1];const path=require('path');"
    "const dir='/work/node_modules/'+name;const p=require(dir+'/package.json');"
    "let b=p.bin;const short=p.name.split('/').pop();if(typeof b==='string'){b={[short]:b};}"
    "const k=Object.keys(b||{});const pick=k.find(x=>x===short)||k[0];"
    "console.log(JSON.stringify({version:p.version,bin:pick?path.resolve(dir,b[pick]):null}));"
)
PYPI_RESOLVE_PY = (
    "import json,sys,importlib.metadata as m;sys.path.insert(0,'/work');"
    "print(json.dumps({'version':m.version(sys.argv[-1]),'bin':'/work/bin/'+sys.argv[-2]}))"
)


def plan_for(spec: PackageSpec) -> Plan:
    if spec.kind == "npm":
        return Plan(
            image=NODE_IMAGE,
            install=["npm", "install", "--prefix", WORK, "--no-audit", "--no-fund", "--loglevel=error", spec.name],
            server=["node", "<bin>", *spec.args],
            driver="js",
            allow_net=NPM_HOSTS,
            resolve=["node", "-e", NPM_RESOLVE_JS, bare_name(spec)],
        )
    if spec.kind == "pypi":
        base = spec.name.split("==")[0].split(">=")[0].split("[")[0]
        cmd = spec.args or [base]
        return Plan(
            image=PYTHON_IMAGE,
            install=["pip", "install", "--target", WORK, "--no-cache-dir", "--disable-pip-version-check", "-q", spec.name],
            server=["<bin>", *cmd[1:]],
            driver="py",
            allow_net=PYPI_HOSTS,
            resolve=["python", "-c", PYPI_RESOLVE_PY, cmd[0], base],
            env={"PYTHONPATH": WORK},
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


def parse_resolve(out: str) -> dict[str, Any]:
    """{"version", "bin"} printed by a plan's resolve command."""
    for line in reversed((out or "").strip().splitlines()):
        try:
            d = json.loads(line)
            if isinstance(d, dict):
                return d
        except ValueError:
            continue
    return {}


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
    """Build BoxLite's NetworkSpec. Fails closed: if this BoxLite can't express the policy, no scan runs."""
    try:
        if allow_net is None:
            spec = boxlite.NetworkSpec(outbound=boxlite.OutboundNetworkSpec(mode="disabled"))
            return spec, "disabled (no guest network interface)"
        spec = boxlite.NetworkSpec(outbound=boxlite.OutboundNetworkSpec(mode="enabled", allow_net=list(allow_net)))
        return spec, "outbound allow-list: " + ", ".join(allow_net)
    except Exception as e:  # older/newer API shape: never fall back to an open network
        raise RuntimeError(f"network isolation unavailable in this BoxLite ({type(e).__name__}: {e}); refusing to scan") from e


async def _probe(box: Any, plan: Plan, server: list[str], probe_timeout_s: int) -> dict[str, Any]:
    runner = ["node", "-e"] if plan.driver == "js" else ["python", "-c"]
    r = await box.exec(
        *runner, driver_source(plan.driver), json.dumps(server),
        env={"PROBE_TIMEOUT_MS": str(probe_timeout_s * 1000), **plan.env},
        timeout=probe_timeout_s + 30,
    )
    probe = parse_probe_output(r.stdout or "")
    probe["exit_code"] = r.exit_code
    return probe


def _box(boxlite: Any, opts: dict[str, Any], report: dict[str, Any], key: str) -> Any:
    try:
        return boxlite.SimpleBox(**opts)
    except TypeError as e:  # fail closed: a box without the requested network policy is not a sandbox we trust
        raise RuntimeError(f"BoxLite rejected the network policy ({e}); refusing to scan") from e


async def run_in_box(spec: PackageSpec | str, probe_timeout_s: int = PROBE_TIMEOUT_S, offline_check: bool = True) -> dict[str, Any]:
    """Install and start the server in a fresh micro-VM and list its tools; then start the same
    installed files again in a second micro-VM with no network and list them again."""
    import boxlite  # Linux (KVM) or Apple Silicon only

    spec = PackageSpec.parse(spec) if isinstance(spec, str) else spec
    plan = plan_for(spec)
    network, network_note = _network_spec(boxlite, plan.allow_net)
    report: dict[str, Any] = {
        "spec": str(spec),
        "sandbox": "boxlite",
        "boxlite_version": getattr(boxlite, "__version__", "unknown"),
        "image": plan.image,
        "network": network_note,
        "allow_net": plan.allow_net or [],
    }
    work = None
    opts: dict[str, Any] = {"image": plan.image, "volumes": list(plan.volumes)}
    if network is not None:
        opts["network"] = network
    if plan.install:
        work = tempfile.mkdtemp(prefix="trustgate-")
        os.chmod(work, 0o777)
        opts["volumes"].append((work, WORK, False))
    if not opts["volumes"]:
        opts.pop("volumes")
    server = list(plan.server)
    try:
        async with _box(boxlite, opts, report, "network") as box:
            if plan.install:
                r = await box.exec(*plan.install, timeout=INSTALL_TIMEOUT_S)
                report["install"] = {"exit_code": r.exit_code, "stderr_tail": (r.stderr or "")[-3000:]}
                if r.exit_code != 0:
                    report["probe"] = {"ok": False, "tools": [], "error": f"install failed with exit code {r.exit_code}"}
                    return report
                rv = await box.exec(*plan.resolve, env=plan.env, timeout=60)
                info = parse_resolve(rv.stdout or "")
                report["resolved_version"] = info.get("version")
                if not info.get("bin"):
                    report["probe"] = {"ok": False, "tools": [], "error": "package has no runnable bin: " + (rv.stderr or "")[-300:]}
                    return report
                server = [info["bin"] if a == "<bin>" else a for a in server]
            else:
                report["resolved_version"] = local_dir_version(spec)
            report["server_command"] = server
            report["probe"] = await _probe(box, plan, server, probe_timeout_s)

        if work and offline_check:
            off_spec, off_note = _network_spec(boxlite, None)
            off_opts: dict[str, Any] = {"image": plan.image, "volumes": [*plan.volumes, (work, WORK, True)]}
            if off_spec is not None:
                off_opts["network"] = off_spec
            report["offline_network"] = off_note
            async with _box(boxlite, off_opts, report, "offline_network") as box:
                report["offline_probe"] = await _probe(box, plan, server, min(probe_timeout_s, 45))
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    return report


def run_local(spec: PackageSpec | str, probe_timeout_s: int = PROBE_TIMEOUT_S) -> dict[str, Any]:
    """Developer-only: same probe on this machine with NO isolation. Never use it on untrusted code."""
    spec = PackageSpec.parse(spec) if isinstance(spec, str) else spec
    plan = plan_for(spec)
    server = list(plan.server)
    if spec.kind == "dir":
        server[1] = str(Path(spec.name).resolve() / (spec.args[0] if spec.args else "index.js"))
    elif spec.kind == "npm":
        server = ["npx", "-y", spec.name, *spec.args]
    else:
        server = spec.args or [bare_name(spec)]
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
    spec = PackageSpec.parse(spec) if isinstance(spec, str) else spec
    if spec.kind == "remote":
        from .remote import run_remote

        return run_remote(spec.name, allow_private=os.environ.get("TRUST_GATE_ALLOW_PRIVATE_HTTP") == "1")
    return run_local(spec) if local else asyncio.run(run_in_box(spec))
