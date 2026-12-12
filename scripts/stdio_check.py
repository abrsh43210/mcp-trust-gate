"""End-to-end check over real stdio: start `trust-gate serve` as a subprocess, like an MCP client would,
then scan -> request_connection -> get_connection_config -> audit_log.

  python scripts/stdio_check.py npm:@modelcontextprotocol/server-memory -- wsl -d Ubuntu-24.04 -u root -- /root/trustgate/bin/trust-gate serve
  python scripts/stdio_check.py npm:@modelcontextprotocol/server-memory -- trust-gate serve
"""
import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main(target: str, cmd: list[str]) -> None:
    params = StdioServerParameters(command=cmd[0], args=cmd[1:])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as s:
            await s.initialize()
            tools = [t.name for t in (await s.list_tools()).tools]
            print("tools:", tools)

            async def call(name: str, args: dict) -> dict:
                r = await s.call_tool(name, args)
                out = json.loads(r.content[0].text)
                print(f"\n== {name} {args}\n" + json.dumps(out, indent=1)[:1500])
                return out

            scan = await call("scan_server", {"target": target})
            sid = scan["scan_id"]
            await call("request_connection", {"scan_id": sid})
            await call("get_connection_config", {"scan_id": sid})
            log = await call("audit_log", {"limit": 5})
            print("\naudit chain ok:", log["chain_ok"], log["detail"])


if __name__ == "__main__":
    sep = sys.argv.index("--")
    asyncio.run(main(sys.argv[1], sys.argv[sep + 1:]))
