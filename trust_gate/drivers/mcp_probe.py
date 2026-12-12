"""Starts an MCP server over stdio, runs initialize + tools/list, prints one result line.
Usage: python -c "<this file>" '<json array: command and args>'   (env PROBE_TIMEOUT_MS)"""
import json, os, subprocess, sys, threading, time

argv = json.loads(sys.argv[-1])
timeout = int(os.environ.get("PROBE_TIMEOUT_MS", "60000")) / 1000
started = time.time()
result = {"ok": False, "serverInfo": None, "protocolVersion": None, "capabilities": None, "instructions": None, "tools": [], "stderr": "", "error": None}
try:
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
except Exception as e:
    child = None
    result["error"] = f"spawn failed: {e}"
err_chunks = []
if child:
    threading.Thread(target=lambda: err_chunks.extend(iter(child.stderr.readline, "")), daemon=True).start()

    def send(msg):
        child.stdin.write(json.dumps(msg) + "\n")
        child.stdin.flush()

    def run():
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp-trust-gate", "version": "0.1.0"}}})
        for line in iter(child.stdout.readline, ""):
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "method" in msg:
                continue  # a request or notification from the server, not a response to us
            if msg.get("id") == 1:
                if "error" in msg:
                    result["error"] = "initialize failed: " + json.dumps(msg["error"]); return
                r = msg["result"]
                result.update(serverInfo=r.get("serverInfo"), protocolVersion=r.get("protocolVersion"), capabilities=r.get("capabilities"),
                              instructions=r.get("instructions") if isinstance(r.get("instructions"), str) else None)
                send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            elif isinstance(msg.get("id"), int) and msg["id"] >= 2:
                if "error" in msg:
                    result["error"] = "tools/list failed: " + json.dumps(msg["error"]); return
                result["tools"].extend(msg["result"].get("tools", []))
                cur = msg["result"].get("nextCursor")
                if cur and msg["id"] < 50:
                    send({"jsonrpc": "2.0", "id": msg["id"] + 1, "method": "tools/list", "params": {"cursor": cur}})
                else:
                    result["ok"] = True; return
        result["error"] = f"server exited with code {child.poll()} before tools/list finished"

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        result["error"] = f"timeout after {int(timeout * 1000)} ms"
    child.kill()
result["stderr"] = "".join(err_chunks)[-8000:]
result["elapsed_ms"] = int((time.time() - started) * 1000)
print("TRUSTGATE_RESULT " + json.dumps(result), flush=True)
