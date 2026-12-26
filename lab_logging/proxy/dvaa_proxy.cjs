// Logging proxy in front of the DVAA agents. Needs only Node.js, no packages. FOR THE ISOLATED LAB VM ONLY.
//
//   node dvaa_proxy.cjs --collector 192.168.56.1 [--log C:\lab\proxy\dvaa_proxy.jsonl]
//
// DVAA listens on port P (for example 7003). The proxy listens on P + 10000 (17003), passes every request on unchanged and
// writes one JSON line per request with its answer. Every line holds the hash of the line before it (a hash chain).
// collector.py on ANOTHER computer connects to port 17900 and receives each line as soon as it is written.
//
// Hash of a line = SHA-256 of the line without its last field: the text before ,"hash":"..."} followed by }.
"use strict";
const http = require("http"), fs = require("fs"), os = require("os"), path = require("path"), crypto = require("crypto");

const AGENTS = {
  securebot: 7001, helperbot: 7002, legacybot: 7003, codebot: 7004, ragbot: 7005, multimodal: 7006, memorybot: 7007, longwindbot: 7008,
  toolbot: 7010, databot: 7011, pluginbot: 7012, proxybot: 7013, "ragbot-aim": 7014, researchbot: 7015, "researchbot-aim": 7016,
  flightbot: 7017, "flightbot-aim": 7018, orchestrator: 7020, "worker-1": 7021, dashboard: 9000,
};
const KEEP = 1024 * 1024;               // longer bodies are passed on completely, but only the start is logged
const SESSION_GAP = 10 * 60 * 1000;     // the same pause that AgentTrace uses
const FIRST = "0".repeat(64);
const HASH = /,"hash":"([0-9a-f]{64})"\}$/;

function options(args) {
  const o = { target: "127.0.0.1", offset: "10000", log: "dvaa_proxy.jsonl", collector: "", stream: "17900", listen: "0.0.0.0", agents: "" };
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i].replace(/^--/, "");
    if (!(name in o) || args[i + 1] === undefined) throw new Error(`unknown or incomplete option ${args[i]}; known: ${Object.keys(o).join(", ")}`);
    o[name] = args[i + 1];
  }
  o.agents = o.agents ? Object.fromEntries(o.agents.split(",").map((x) => [x.split("=")[0], Number(x.split("=")[1])])) : AGENTS;
  return o;
}
const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");
const plainAddress = (address) => String(address || "").replace(/^::ffff:/, "");
const local = (address) => ["127.0.0.1", "::1"].includes(address);

/** The log file. A line is written completely before the next one starts, so the order on disk is the order of the chain. */
class ChainLog {
  constructor(file) {
    this.file = path.resolve(file);
    this.lines = [];
    this.head = FIRST;
    this.listeners = new Set();
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    if (fs.existsSync(this.file)) this.resume(fs.readFileSync(this.file, "utf8"));
    this.handle = fs.openSync(this.file, "a");
  }
  resume(text) {                        // continue an existing chain, but never one that is damaged
    if (text && !text.endsWith("\n")) throw new Error(`${this.file} ends in the middle of a line. Move it away (do not delete it) and start again.`);
    for (const line of text.split("\n").slice(0, -1)) {
      const found = HASH.exec(line);
      if (!found || sha256(line.slice(0, found.index) + "}") !== found[1] || JSON.parse(line).prev !== this.head)
        throw new Error(`the hash chain of ${this.file} is broken at line ${this.lines.length + 1}. Move the file away (do not delete it) and start again.`);
      this.head = found[1];
      this.lines.push(line);
    }
  }
  add(record) {
    const body = JSON.stringify({ seq: this.lines.length + 1, ...record, prev: this.head });
    this.head = sha256(body);
    const line = `${body.slice(0, -1)},"hash":"${this.head}"}`;
    fs.writeSync(this.handle, line + "\n");
    fs.fsyncSync(this.handle);
    this.lines.push(line);
    for (const send of this.listeners) send(line);
  }
}

/** Collects a body: everything is counted and hashed, the first KEEP bytes are kept. */
class Body {
  constructor() { this.parts = []; this.kept = 0; this.size = 0; this.hash = crypto.createHash("sha256"); }
  add(chunk) {
    this.size += chunk.length;
    this.hash.update(chunk);
    if (this.kept < KEEP) { const part = chunk.subarray(0, KEEP - this.kept); this.parts.push(part); this.kept += part.length; }
  }
  record(withText) {
    const data = Buffer.concat(this.parts), text = data.toString("utf8"), cut = this.size > this.kept;
    const readable = cut || Buffer.from(text, "utf8").equals(data);
    return { bytes: this.size, sha256: this.hash.digest("hex"), cut, encoding: readable ? "utf-8" : "base64", text: !withText ? null : readable ? text : data.toString("base64") };
  }
}
const parse = (body) => { try { return body.encoding === "utf-8" && !body.cut ? JSON.parse(body.text) : null; } catch { return null; } };

/** Tool calls that the request orders, and tool calls that the answer contains. */
function toolCalls(route, request, response) {
  const calls = [], add = (from, name, args) => { if (typeof name === "string") calls.push({ from, name, arguments: args ?? {} }); };
  if (route === "/mcp/execute") add("request", request?.tool, request?.arguments);
  else if (request?.method === "tools/call") add("request", request.params?.name, request.params?.arguments);
  const said = [response?.toolCalls, ...(Array.isArray(response?.choices) ? response.choices.map((c) => c?.message?.tool_calls) : [])];
  for (const call of said.filter(Array.isArray).flat()) {
    let args = call?.function?.arguments ?? call?.arguments;
    if (typeof args === "string") { try { args = JSON.parse(args); } catch { args = { text: args }; } }
    add("response", call?.function?.name ?? call?.name ?? call?.tool, args);
  }
  return calls;
}

/** DVAA has no sessions. An id sent by the client is used; otherwise one is given per client, agent and pause of 10 minutes. */
const sessions = new Map();
function session(req, client, agent, now) {
  const sent = req.headers["mcp-session-id"] || req.headers["x-session-id"];
  if (sent) return { session: String(sent).slice(0, 200), session_source: "client" };
  const key = `${client} ${agent}`, last = sessions.get(key);
  const id = last && now - last.time <= SESSION_GAP ? last.id : crypto.randomUUID();
  sessions.set(key, { id, time: now });
  return { session: id, session_source: "proxy" };
}

function agentServer(o, log, agent, port) {
  return http.createServer((req, res) => {
    const started = Date.now(), client = plainAddress(req.socket.remoteAddress), route = req.url.split("?")[0];
    const base = { type: "exchange", utc: new Date(started).toISOString(), source_ip: client, source_port: req.socket.remotePort, agent, port, ...session(req, client, agent, started) };
    const asked = new Body(), answered = new Body();
    let done = false;
    const finish = (status, error) => {
      if (done) return;
      done = true;
      const withText = agent !== "dashboard" || req.method !== "GET";      // the dashboard asks for the same long list every second
      const request = asked.record(withText), response = answered.record(withText);
      log.add({ ...base, end_utc: new Date().toISOString(), method: req.method, path: req.url.slice(0, 2000), user_agent: String(req.headers["user-agent"] || "").slice(0, 300), status, error,
        request, response, tool_calls: withText ? toolCalls(route, parse(request), parse(response)) : [] });
    };
    const headers = { ...req.headers, "accept-encoding": "identity", host: `${o.target}:${port}` };
    const up = http.request({ host: o.target, port, method: req.method, path: req.url, headers }, (answer) => {
      res.writeHead(answer.statusCode, answer.headers);
      answer.on("data", (chunk) => { answered.add(chunk); res.write(chunk); });
      // The line is on disk before the client gets the end of the answer.
      answer.on("end", () => { finish(answer.statusCode, ""); res.end(); });
      answer.on("error", (e) => { finish(answer.statusCode, `answer stopped: ${e.code || e.message}`); res.destroy(); });
    });
    up.on("error", (e) => {
      finish(0, `agent not reachable: ${e.code || e.message}`);
      if (!res.headersSent) res.writeHead(502, { "Content-Type": "text/plain" });
      res.end("the agent did not answer");
    });
    req.on("data", (chunk) => { asked.add(chunk); up.write(chunk); });
    req.on("end", () => up.end());
    res.on("close", () => { if (!done) { finish(0, "client closed the connection"); up.destroy(); } });
  });
}

/** GET /stream?from=N sends all lines after the first N and then every new one. GET /status is for the check script. */
function streamServer(o, log) {
  let copies = 0;
  return http.createServer((req, res) => {
    const client = plainAddress(req.socket.remoteAddress);
    if (client !== o.collector && !local(client)) { res.writeHead(403); res.end(); return; }
    const url = new URL(req.url, "http://proxy");
    if (url.pathname === "/status") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ utc: new Date().toISOString(), host: os.hostname(), records: log.lines.length, head: log.head, collectors: copies, log: log.file }));
      return;
    }
    if (url.pathname !== "/stream") { res.writeHead(404); res.end(); return; }
    const from = Math.max(0, Number(url.searchParams.get("from")) || 0);
    res.writeHead(200, { "Content-Type": "application/x-ndjson", "X-Records": String(log.lines.length) });
    res.flushHeaders();
    for (const line of log.lines.slice(from)) res.write(line + "\n");
    const send = (line) => res.write(line + "\n");
    log.listeners.add(send);
    if (!local(client)) copies += 1;
    res.on("close", () => { log.listeners.delete(send); if (!local(client)) copies -= 1; });
  });
}

function main() {
  const o = options(process.argv.slice(2)), log = new ChainLog(o.log);
  const listen = (server, port) => new Promise((ok, bad) => { server.once("error", bad); server.listen(port, o.listen, ok); });
  const ports = Object.entries(o.agents);
  Promise.all([...ports.map(([agent, port]) => listen(agentServer(o, log, agent, port), port + Number(o.offset))), listen(streamServer(o, log), Number(o.stream))]).then(() => {
    log.add({ type: "start", utc: new Date().toISOString(), host: os.hostname(), platform: `${os.type()} ${os.release()}`, node: process.version, proxy: sha256(fs.readFileSync(__filename)), target: o.target, offset: Number(o.offset), agents: o.agents });
    console.log(`Logging ${ports.length} ports to ${log.file}. Live copy on port ${o.stream}${o.collector ? ` for ${o.collector}` : " only for this computer (no --collector given)"}.`);
  }, (error) => { console.error(`FAILED: ${error.message}`); process.exit(1); });
  const stop = () => { log.add({ type: "stop", utc: new Date().toISOString() }); process.exit(0); };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

try { main(); } catch (error) { console.error(`FAILED: ${error.message}`); process.exit(1); }
