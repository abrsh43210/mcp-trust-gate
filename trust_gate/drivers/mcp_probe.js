// Starts an MCP server over stdio, runs initialize + tools/list, prints one result line.
// Usage: node -e "<this file>" '<json array: command and args>'   (env PROBE_TIMEOUT_MS)
const { spawn } = require("child_process");
const argv = JSON.parse(process.argv[process.argv.length - 1]);
const timeoutMs = Number(process.env.PROBE_TIMEOUT_MS || 60000);
const started = Date.now();
const result = { ok: false, serverInfo: null, protocolVersion: null, capabilities: null, instructions: null, tools: [], stderr: "", error: null };
let done = false;
const child = spawn(argv[0], argv.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
function finish(err) {
  if (done) return;
  done = true;
  if (err) result.error = String(err);
  result.elapsed_ms = Date.now() - started;
  result.stderr = result.stderr.slice(-8000);
  process.stdout.write("TRUSTGATE_RESULT " + JSON.stringify(result) + "\n");
  try { child.kill("SIGKILL"); } catch (e) {}
  setTimeout(() => process.exit(0), 50);
}
const timer = setTimeout(() => finish("timeout after " + timeoutMs + " ms"), timeoutMs);
function send(msg) { child.stdin.write(JSON.stringify(msg) + "\n"); }
child.stdin.on("error", () => {});
child.on("error", (e) => finish("spawn failed: " + e.message));
child.on("exit", (code) => { if (!done) finish("server exited with code " + code + " before tools/list finished"); });
child.stderr.on("data", (d) => { result.stderr += d.toString(); if (result.stderr.length > 64000) result.stderr = result.stderr.slice(-16000); });
let buf = "";
child.stdout.on("data", (d) => {
  buf += d.toString();
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch (e) { continue; }
    if (msg.method) continue; // a request or notification from the server, not a response to us
    if (msg.id === 1) {
      if (msg.error) return finish("initialize failed: " + JSON.stringify(msg.error));
      result.serverInfo = msg.result.serverInfo || null;
      result.protocolVersion = msg.result.protocolVersion || null;
      result.capabilities = msg.result.capabilities || null;
      result.instructions = typeof msg.result.instructions === "string" ? msg.result.instructions : null;
      send({ jsonrpc: "2.0", method: "notifications/initialized" });
      send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    } else if (typeof msg.id === "number" && msg.id >= 2) {
      if (msg.error) return finish("tools/list failed: " + JSON.stringify(msg.error));
      result.tools.push(...(msg.result.tools || []));
      if (msg.result.nextCursor && msg.id < 50) {
        send({ jsonrpc: "2.0", id: msg.id + 1, method: "tools/list", params: { cursor: msg.result.nextCursor } });
      } else {
        result.ok = true;
        clearTimeout(timer);
        finish(null);
      }
    }
  }
});
send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mcp-trust-gate", version: "0.1.0" } } });
