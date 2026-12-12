import shutil
from pathlib import Path

import pytest

from trust_gate.sandbox import PackageSpec, parse_probe_output, plan_for, run_local

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "poisoned-server"


def test_parse_specs():
    s = PackageSpec.parse("npm:@modelcontextprotocol/server-everything@2.4.1#stdio")
    assert (s.kind, s.name, s.args) == ("npm", "@modelcontextprotocol/server-everything@2.4.1", ["stdio"])
    assert s.registry_ref == "npm:@modelcontextprotocol/server-everything"
    assert PackageSpec.parse("@scope/pkg").kind == "npm"
    assert PackageSpec.parse("pypi:mcp-server-time==1.0").registry_ref == "pypi:mcp-server-time"
    assert PackageSpec.parse("dir:fixtures/x").registry_ref is None


def test_plans_pick_image_and_network():
    npm = plan_for(PackageSpec.parse("npm:@a/b"))
    assert npm.image.startswith("node:") and npm.allow_net == ["registry.npmjs.org"] and npm.server[:2] == ["node", "<bin>"]
    assert "--prefix" in npm.install and npm.resolve[-1] == "@a/b"
    py = plan_for(PackageSpec.parse("pypi:mcp-server-time"))
    assert py.image.startswith("python:") and "pypi.org" in py.allow_net and py.server == ["<bin>"]
    assert py.env == {"PYTHONPATH": "/work"} and py.resolve[-2:] == ["mcp-server-time", "mcp-server-time"]
    d = plan_for(PackageSpec.parse("dir:fixtures/poisoned-server"))
    assert d.allow_net is None and d.install is None and d.volumes[0][2] is True


def test_parse_probe_output():
    out = 'noise\nTRUSTGATE_RESULT {"ok": true, "tools": [{"name": "a"}]}\n'
    assert parse_probe_output(out)["tools"] == [{"name": "a"}]
    assert parse_probe_output("nothing")["ok"] is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_probe_against_local_fixture():
    rep = run_local(f"dir:{FIXTURE}", probe_timeout_s=20)
    probe = rep["probe"]
    assert probe["ok"], probe
    assert probe["serverInfo"]["name"] == "poisoned-fixture"
    assert [t["name"] for t in probe["tools"]] == ["add", "weather"]


def test_parse_resolve():
    from trust_gate.sandbox import parse_resolve
    assert parse_resolve('npm warn x\n{"version": "2.2.3", "bin": "/work/node_modules/a/dist/index.js"}\n')["version"] == "2.2.3"
    assert parse_resolve("") == {}
