import pytest

from trust_gate.wellknown import WellknownClient, classify_endpoint

SEARCH = {"results": [
    {"handle": "everything", "name": "Everything", "kind": "mcp_server", "primaryEndpointUrl": "npm:@modelcontextprotocol/server-everything",
     "status": "unknown", "statusReason": "Distributed as a package", "packageFacts": None},
    {"handle": "flockfs", "name": "flockfs", "kind": "mcp_server", "primaryEndpointUrl": "https://app.flockfs.com/mcp",
     "status": "live", "statusReason": "Responded 3h ago.", "packageFacts": None},
    {"handle": "py-thing", "name": "Py", "kind": "mcp_server", "primaryEndpointUrl": "https://x.example/mcp",
     "status": "live", "packageFacts": {"registry": "pypi", "name": "py-thing"}},
]}
RECORD = {"handle": "everything", "kind": "mcp_server",
          "declared": {"name": "Everything", "tools": [{"name": "echo"}, {"name": "add"}],
                       "endpoints": [{"url": "npm:@modelcontextprotocol/server-everything", "type": "package_npm"}]},
          "observed": {"status": "unknown", "statusReason": "package"}}
TOOLS = {"handle": "everything", "current": {"tools": [{"name": "echo"}], "hiddenText": {"level": "none"}}}


class FakeFetch:
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, body):
        self.calls.append((method, url, body))
        if "/search" in url:
            return SEARCH
        if url.endswith("/resolve"):
            return {"candidates": SEARCH["results"][1:2]}
        if url.endswith("/agents/everything/tools"):
            return TOOLS
        if url.endswith("/agents/everything"):
            return RECORD
        raise RuntimeError("404 " + url)


def test_classify_endpoint():
    assert classify_endpoint("npm:@a/b") == ("package_npm", "npm:@a/b", None)
    assert classify_endpoint("pypi:x") == ("package_pypi", "pypi:x", None)
    assert classify_endpoint("https://h/mcp") == ("remote", None, "https://h/mcp")
    assert classify_endpoint(None)[0] == "unknown"


def test_search_maps_candidates():
    c = WellknownClient(fetch=FakeFetch()).search("files")
    assert [x.transport for x in c] == ["package_npm", "remote", "remote"]
    assert c[2].package == "pypi:py-thing"  # from packageFacts
    assert c[1].remote_url == "https://app.flockfs.com/mcp"


def test_resolve_posts_need():
    f = FakeFetch()
    c = WellknownClient(fetch=f).resolve("multiplayer files", require_live=True)
    assert c[0].handle == "flockfs"
    assert f.calls[0][0] == "POST" and f.calls[0][2] == {"need": "multiplayer files", "requireLive": True}


def test_find_package_by_handle_and_enrich():
    client = WellknownClient(fetch=FakeFetch())
    c = client.find_package("npm:@modelcontextprotocol/server-everything")
    assert c and c.handle == "everything"
    client.enrich(c)
    assert c.declared_tools == ["echo", "add"]
    assert c.observed_tools == ["echo"]
    assert c.extra["wellknown_hidden_text"] == "none"


def test_find_package_missing_returns_none():
    assert WellknownClient(fetch=FakeFetch()).find_package("npm:@nobody/server-nothing") is None
