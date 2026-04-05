/**
 * Discovery service: lists all active pi-remote sessions.
 *
 * Runs as a detached process on port 7008. The first pi-remote session
 * spawns it; subsequent sessions register against it. When the last
 * session deregisters, the service cleans up its Tailscale route and exits.
 *
 * Localhost API (no auth):
 *   GET  /api/token         → { token }
 *   GET  /api/sessions      → { sessions: [...] }
 *   POST /api/sessions      → register { sessionId, port, cwd }
 *   DELETE /api/sessions/:id → deregister (auto-shutdown when empty)
 *
 * Web UI (token-authed):
 *   GET / → session list (cards with cwd + relative time)
 */

import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createConnection } from "node:net";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { findTailscaleBin, getTailscaleHostname, tailscaleServe, tailscaleServeOff } from "./tailscale.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

export const DISCOVERY_PORT = 7008;
const HOST = "0.0.0.0";
const PI_SESSIONS_DIR = join(homedir(), ".pi", "agent", "sessions");

// ---------- Trusted hosts ----------

const TRUSTED_HOSTS = new Set<string>(
	(process.env.PI_REMOTE_TRUSTED_HOSTS || "").split(",").map(h => h.trim().toLowerCase()).filter(Boolean)
);
if (!process.env.PI_REMOTE_REQUIRE_TOKEN) {
	TRUSTED_HOSTS.add("localhost");
	TRUSTED_HOSTS.add("127.0.0.1");
}
TRUSTED_HOSTS.add("pir.xcc.es");

function addTrustedHost(h: string): void {
	if (h && !process.env.PI_REMOTE_REQUIRE_TOKEN) TRUSTED_HOSTS.add(h.toLowerCase());
}

function isAuthSkipped(req: IncomingMessage): boolean {
	const host = (req.headers.host || "").split(":")[0].toLowerCase();
	return TRUSTED_HOSTS.has(host) || TRUSTED_HOSTS.has("*");
}

// ---------- Sessions ----------

interface Session {
	sessionId: string;
	port: number;
	cwd: string;
	startedAt: string; // ISO string
}

interface MergedSession extends Session {
	diskOnly: boolean;
}

const sessions = new Map<string, Session>();
const TOKEN = randomBytes(16).toString("hex");

let server: Server | null = null;
let tsBin: string | null = null;
let tsHostname: string | null = null;
let tailscaleUrl: string | null = null;
const TS_SERVE_PATH = "/pi/";

// ---------- Health check: prune dead sessions ----------

function probePort(port: number): Promise<boolean> {
	return new Promise(resolve => {
		const sock = createConnection({ port, host: "127.0.0.1" }, () => { sock.destroy(); resolve(true); });
		sock.setTimeout(1000);
		sock.on("timeout", () => { sock.destroy(); resolve(false); });
		sock.on("error", () => resolve(false));
	});
}

async function pruneStaleSessions(): Promise<void> {
	for (const [id, s] of sessions) {
		if (!s.port) continue;
		const alive = await probePort(s.port);
		if (!alive) sessions.delete(id);
	}
}

setInterval(pruneStaleSessions, 15000);

// ---------- Disk session scanning ----------

function scanDiskSessions(): MergedSession[] {
	try {
		const dirs = readdirSync(PI_SESSIONS_DIR, { withFileTypes: true })
			.filter(e => e.isDirectory() && e.name.startsWith("--"));
		const result: MergedSession[] = [];
		for (const d of dirs) {
			const sessionDir = join(PI_SESSIONS_DIR, d.name);
			try {
				const files = readdirSync(sessionDir)
					.filter(f => f.endsWith(".jsonl"))
					.sort();
				if (files.length === 0) continue;
				const latest = files[files.length - 1];
				const firstLine = readFileSync(join(sessionDir, latest), "utf8").split("\n")[0];
				const meta = JSON.parse(firstLine);
				if (!meta.cwd) continue;
				result.push({
					cwd: meta.cwd,
					sessionId: meta.id || d.name,
					port: 0,
					startedAt: meta.timestamp || new Date(0).toISOString(),
					diskOnly: true,
				});
			} catch {}
		}
		return result;
	} catch { return []; }
}

function mergedSessions(): MergedSession[] {
	const activeCwds = new Set(Array.from(sessions.values()).map(s => s.cwd));
	const disk = scanDiskSessions().filter(s => !activeCwds.has(s.cwd));
	const active: MergedSession[] = Array.from(sessions.values()).map(s => ({ ...s, diskOnly: false }));
	return [...active, ...disk].sort((a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime());
}

// ---------- Helpers ----------

function relativeTime(iso: string): string {
	const diff = Date.now() - new Date(iso).getTime();
	const mins = Math.floor(diff / 60000);
	if (mins < 1) return "just now";
	if (mins < 60) return `${mins} min ago`;
	const hrs = Math.floor(mins / 60);
	if (hrs < 24) return `${hrs}h ${mins % 60}m ago`;
	return `${Math.floor(hrs / 24)}d ago`;
}

function isLocalhost(req: IncomingMessage): boolean {
	const addr = req.socket.remoteAddress;
	return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

// ---------- HTML rendering ----------

function sessionCard(s: MergedSession, baseUrl: string, token: string): string {
	const url = `${baseUrl}/pi/${s.sessionId}/?token=${token}`;
	const shortCwd = s.cwd.replace(new RegExp("^" + homedir().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), "~");
	const escapedCwd = shortCwd.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

	if (s.diskOnly) {
		return `\n<div class="card disk" data-cwd="${s.cwd.replace(/"/g, "&quot;")}">`
			+ `\n\t<div class="card-row"><div class="cwd">${escapedCwd}</div><button class="start-btn" onclick="spawnFromCard(this)">Start</button></div>`
			+ `\n\t<div class="meta">${relativeTime(s.startedAt)}</div>`
			+ `\n</div>`;
	}
	return `\n<a href="${url}" class="card">`
		+ `\n\t<div class="cwd">${escapedCwd}</div>`
		+ `\n\t<div class="meta"><span class="active-dot"></span> active · ${relativeTime(s.startedAt)}</div>`
		+ `\n</a>`;
}

function renderPage(): string {
	const baseUrl = tailscaleUrl ? `https://${tsHostname}` : `http://127.0.0.1:${DISCOVERY_PORT}`;
	const sessionList = mergedSessions();

	const cardsHtml =
		sessionList.length > 0
			? sessionList.map((s) => sessionCard(s, baseUrl, TOKEN)).join("\n")
			: '<div class="empty">No active sessions</div>';

	return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>pi remote</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;background:#0a0a0a;color:#d4d4d4;font-family:system-ui,sans-serif}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.container{max-width:400px;width:100%}
h1{font-size:18px;color:#e0e0e0;margin-bottom:16px;text-align:center}
.card{display:block;background:#1a1a1a;border:1px solid #333;border-radius:10px;padding:16px 20px;margin-bottom:12px;text-decoration:none;color:inherit;transition:border-color 0.15s}
.card:hover{border-color:#555}
.cwd{font-size:14px;color:#e0e0e0;font-family:ui-monospace,monospace;word-break:break-all}
.meta{font-size:11px;color:#666;margin-top:6px}
.empty{background:#1a1a1a;border:1px solid #333;border-radius:10px;padding:24px 28px;text-align:center;font-size:12px;color:#888}
.active-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:#4ade80;margin-right:4px;vertical-align:middle}
.card.disk{cursor:default}
.card.disk:hover{border-color:#333}
.card-row{display:flex;align-items:center;gap:8px}
.card-row .cwd{flex:1}
.start-btn{background:#1a2e1a;border:1px solid #2d5a2d;border-radius:6px;padding:4px 12px;color:#4ade80;font-size:12px;cursor:pointer;white-space:nowrap}
.start-btn:hover{background:#1f3a1f;border-color:#3d7a3d}
.start-btn:disabled{opacity:0.5;cursor:default}
.spawn{margin-bottom:16px;position:relative}
.spawn-row{display:flex;gap:8px}
.spawn-input{flex:1;background:#1a1a1a;border:1px solid #333;border-radius:8px;padding:10px 14px;color:#e0e0e0;font-family:ui-monospace,monospace;font-size:13px;outline:none}
.spawn-input:focus{border-color:#555}
.spawn button{background:#2a2a2a;border:1px solid #444;border-radius:8px;padding:10px 16px;color:#e0e0e0;font-size:13px;cursor:pointer;white-space:nowrap}
.spawn button:hover{background:#333;border-color:#555}
.spawn button:disabled{opacity:0.5;cursor:default}
.browser{background:#1a1a1a;border:1px solid #333;border-radius:8px;margin-top:4px;max-height:250px;overflow-y:auto;display:none;position:absolute;left:0;right:0;z-index:10}
.browser.open{display:block}
.browser-item{padding:8px 14px;font-size:13px;font-family:ui-monospace,monospace;cursor:pointer;border-bottom:1px solid #222}
.browser-item:hover,.browser-item.active{background:#252525}
.browser-item:last-child{border-bottom:none}
.browser-up{color:#888}
.browser-match{color:#facc15}
</style>
</head>
<body>
<div class="container">
<h1>pi remote</h1>
<div class="spawn" id="spawn">
<div class="spawn-row">
<input class="spawn-input" id="spawn-input" value="~/dev/" autocomplete="off" spellcheck="false"/>
<button id="spawn-btn" onclick="spawnSession()">+ New</button>
</div>
<div class="browser" id="browser"></div>
</div>
${cardsHtml}
</div>
<script>
var inputEl=document.getElementById('spawn-input');
var browserEl=document.getElementById('browser');
var allEntries=[];
var currentDir='';
var activeIdx=-1;
var debounceTimer=null;
function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
function browse(dir,thenFilter){
  var q=dir?'?dir='+encodeURIComponent(dir):'';
  fetch('/api/browse'+q).then(function(r){return r.json()}).then(function(d){
    if(d.error)return;
    currentDir=d.dir;
    allEntries=[];
    if(d.parent!==d.dir) allEntries.push({name:'..',path:d.parent,up:true});
    d.entries.forEach(function(e){allEntries.push(e)});
    renderList(thenFilter||'');
    browserEl.classList.add('open');
  });
}
function renderList(filter){
  activeIdx=-1;
  var f=filter.toLowerCase();
  var exact=[];
  var starts=[];
  var contains=[];
  var ups=[];
  allEntries.forEach(function(e){
    if(e.up){ups.push(e);return}
    if(!f){contains.push(e);return}
    var n=e.name.toLowerCase();
    if(n===f) exact.push(e);
    else if(n.indexOf(f)===0) starts.push(e);
    else if(n.indexOf(f)!==-1) contains.push(e);
  });
  var shown=ups.concat(exact,starts,contains);
  var html='';
  shown.forEach(function(e,i){
    var cls='browser-item'+(e.up?' browser-up':'');
    var label=e.up?'\u2190 ..':esc(e.name)+'/';
    if(f&&!e.up){
      var idx=e.name.toLowerCase().indexOf(f);
      if(idx!==-1) label=esc(e.name.slice(0,idx))+'<span class="browser-match">'+esc(e.name.slice(idx,idx+f.length))+'</span>'+esc(e.name.slice(idx+f.length))+'/';
    }
    html+='<div class="'+cls+'" data-idx="'+i+'" data-path="'+esc(e.path)+'" onclick="pickItem(this)">'+label+'</div>';
  });
  if(!shown.length) html='<div class="browser-item" style="color:#666">No matches</div>';
  browserEl.innerHTML=html;
}
function pickItem(el){
  var path=el.dataset.path;
  inputEl.value=path;
  inputEl.focus();
  browse(path);
}
inputEl.addEventListener('focus',function(){
  if(!browserEl.classList.contains('open')) browse(inputEl.value||undefined);
});
inputEl.addEventListener('click',function(){
  if(!browserEl.classList.contains('open')) browse(inputEl.value||undefined);
});
inputEl.addEventListener('input',function(){
  clearTimeout(debounceTimer);
  debounceTimer=setTimeout(function(){
    var v=inputEl.value;
    if(!v){browse();return}
    if(v.endsWith('/')){browse(v);return}
    var parts=v.split('/');
    var filter=parts.pop();
    var dir=parts.join('/');
    if(!dir){renderList(filter);return}
    var normDir=dir.replace(/^~/,currentDir.match(/^\\/Users\\/[^\\/]+/)?.[0]||'');
    if(normDir!==currentDir){browse(dir,filter)} else {renderList(filter)}
  },100);
});
inputEl.addEventListener('keydown',function(e){
  var items=browserEl.querySelectorAll('.browser-item[data-path]');
  if(e.key==='ArrowDown'){e.preventDefault();activeIdx=Math.min(activeIdx+1,items.length-1);highlightItem(items)}
  else if(e.key==='ArrowUp'){e.preventDefault();activeIdx=Math.max(activeIdx-1,0);highlightItem(items)}
  else if(e.key==='Enter'){
    e.preventDefault();
    if(activeIdx>=0&&items[activeIdx]){pickItem(items[activeIdx])}
    else{spawnSession()}
  }
  else if(e.key==='Escape'){browserEl.classList.remove('open')}
});
function highlightItem(items){
  items.forEach(function(el,i){el.classList.toggle('active',i===activeIdx)});
  if(items[activeIdx])items[activeIdx].scrollIntoView({block:'nearest'});
}
document.addEventListener('click',function(e){
  if(!document.getElementById('spawn').contains(e.target)) browserEl.classList.remove('open');
});
function doSpawn(cwd,btn,label){
  btn.disabled=true;btn.textContent='Starting\u2026';
  fetch('/api/spawn',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cwd:cwd})})
  .then(function(r){return r.json()})
  .then(function(d){
    if(d.error){alert(d.error);btn.disabled=false;btn.textContent=label;return}
    setTimeout(function(){location.reload()},3000);
  })
  .catch(function(e){alert(e.message);btn.disabled=false;btn.textContent=label});
}
function spawnSession(){
  doSpawn(inputEl.value||undefined,document.getElementById('spawn-btn'),'+ New');
}
function spawnFromCard(btn){
  var card=btn.closest('.card');
  doSpawn(card.dataset.cwd,btn,'Start');
}
</script>
</body>
</html>`;
}

function styledErrorPage(title: string, message: string): string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>pi remote</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;background:#0a0a0a;color:#d4d4d4;font-family:system-ui,sans-serif}
body{display:flex;align-items:center;justify-content:center}
.card{background:#1a1a1a;border:1px solid #333;border-radius:10px;padding:24px 28px;max-width:300px;width:90%;text-align:center}
h2{margin-bottom:8px;font-size:16px;color:#e0e0e0}
p{font-size:12px;color:#888}
</style>
</head>
<body>
<div class="card">
<h2>${title}</h2>
<p>${message}</p>
</div>
</body>
</html>`;
}

// ---------- Request handler ----------

function shutdown(): void {
	if (tsBin && tailscaleUrl) tailscaleServeOff(tsBin, TS_SERVE_PATH);
	server?.close();
	process.exit(0);
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
	const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host}`);
	const url = parsedUrl.pathname;
	const method = req.method ?? "GET";

	// CORS
	res.setHeader("Access-Control-Allow-Origin", "*");
	res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
	res.setHeader("Access-Control-Allow-Headers", "Content-Type");
	if (method === "OPTIONS") {
		res.writeHead(200);
		res.end();
		return;
	}

	// Localhost-only API (no token needed — same machine only)
	if (isLocalhost(req)) {
		if (url === "/api/token" && method === "GET") {
			res.writeHead(200, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ token: TOKEN }));
			return;
		}

		if (url === "/api/sessions" && method === "GET") {
			res.writeHead(200, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ sessions: mergedSessions() }));
			return;
		}

		if (url === "/api/sessions" && method === "POST") {
			const chunks: Buffer[] = [];
			for await (const chunk of req) chunks.push(chunk as Buffer);
			const body = JSON.parse(Buffer.concat(chunks).toString());
			const { sessionId, port, cwd } = body;
			sessions.set(sessionId, { sessionId, port, cwd, startedAt: new Date().toISOString() });
			res.writeHead(200, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ ok: true }));
			return;
		}

		if (url.startsWith("/api/sessions/") && method === "DELETE") {
			const sessionId = url.slice("/api/sessions/".length);
			sessions.delete(sessionId);
			res.writeHead(200, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ ok: true }));
			// Shut down if no sessions remain
			if (sessions.size === 0) setTimeout(shutdown, 500);
			return;
		}
	}

	// Spawn and browse APIs — available from localhost or trusted hosts
	if (isLocalhost(req) || isAuthSkipped(req)) {
		if (url === "/api/spawn" && method === "POST") {
			try {
				const chunks: Buffer[] = [];
				for await (const chunk of req) chunks.push(chunk as Buffer);
				const body = JSON.parse(Buffer.concat(chunks).toString());
				const cwd = resolve((body.cwd || "").replace(/^~/, homedir()) || process.env.HOME || "/");
				const cliPath = join(__dirname, "cli.js");
				const child = spawn(process.execPath, [cliPath], {
					detached: true,
					stdio: "ignore",
					cwd,
					env: { ...process.env },
				});
				child.unref();
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(JSON.stringify({ ok: true, pid: child.pid }));
			} catch (e: any) {
				res.writeHead(500, { "Content-Type": "application/json" });
				res.end(JSON.stringify({ error: e.message }));
			}
			return;
		}

		if (url === "/api/browse" && method === "GET") {
			const DEFAULT_ROOT = process.env.PI_REMOTE_BROWSE_ROOT || join(homedir(), "dev");
			const dir = parsedUrl.searchParams.get("dir") || DEFAULT_ROOT;
			const abs = resolve(dir.replace(/^~/, homedir()));
			try {
				const entries = readdirSync(abs, { withFileTypes: true })
					.filter(e => e.isDirectory() && !e.name.startsWith("."))
					.map(e => ({ name: e.name, path: join(abs, e.name) }))
					.sort((a, b) => a.name.localeCompare(b.name));
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(JSON.stringify({ dir: abs, parent: dirname(abs), entries }));
			} catch (e: any) {
				res.writeHead(400, { "Content-Type": "application/json" });
				res.end(JSON.stringify({ error: e.message }));
			}
			return;
		}
	}

	// Web UI: token-authed
	if (url === "/" && method === "GET") {
		if (!isAuthSkipped(req)) {
			const urlToken = parsedUrl.searchParams.get("token");
			if (urlToken !== TOKEN) {
				res.writeHead(403, { "Content-Type": "text/html; charset=utf-8" });
				res.end(styledErrorPage("Access denied", "Invalid or missing access token."));
				return;
			}
		}
		res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
		res.end(renderPage());
		return;
	}

	res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
	res.end(styledErrorPage("Not found", "This page does not exist."));
}

// ---------- Server startup ----------

export function startDiscoveryService(): Promise<void> {
	return new Promise((resolve, reject) => {
		const httpServer = createServer(handleRequest);

		httpServer.listen(DISCOVERY_PORT, HOST, () => {
			server = httpServer;

			// Set up Tailscale route for /pi/
			tsBin = findTailscaleBin();
			if (tsBin) {
				tsHostname = getTailscaleHostname(tsBin);
				if (tsHostname) {
					addTrustedHost(tsHostname);
					const served = tailscaleServe(tsBin, DISCOVERY_PORT, TS_SERVE_PATH);
					if (served) {
						tailscaleUrl = `https://${tsHostname}${TS_SERVE_PATH}`;
					}
				}
			}

			resolve();
		});

		httpServer.on("error", (err: NodeJS.ErrnoException) => {
			reject(err);
		});
	});
}
