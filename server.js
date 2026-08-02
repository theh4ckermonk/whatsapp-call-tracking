import { createReadStream, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const root = fileURLToPath(new URL('.', import.meta.url));
const captures = new Map();
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function send(res, status, payload) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk.toString(); });
    req.on('end', () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
  });
}

function finishCapture(capture, status, error = null) {
  if (capture.status !== 'running') return;
  capture.status = status;
  capture.error = error;
  capture.stoppedAt = new Date().toISOString();
}

function startCapture(res, routing = 'p2p') {
  // Note: `startCapture` now expects routing to be set on the capture object.
  const id = randomUUID();
  const capture = { id, source: 'whatsapp-web', routing: routing || 'p2p', status: 'running', packets: 0, bytes: 0, endpoint: null, internalEvents: [], error: null, startedAt: new Date().toISOString(), process: null, stderr: '' };
  const script = join(root, 'capture.py');
  // If routing is relay, pass an argument to the helper for completeness.
  const args = [script, '--json', '--mode', 'whatsapp-web'];
  if (capture.routing) args.push('--routing', capture.routing);
  const helperProcess = spawn(process.env.PYTHON || 'python', args, { cwd: root, windowsHide: true });
  capture.process = helperProcess;
  captures.set(id, capture);

  let stdoutBuffer = '';
  helperProcess.stdout.on('data', (chunk) => {
    stdoutBuffer += chunk.toString();
    const lines = stdoutBuffer.split(/\r?\n/);
    stdoutBuffer = lines.pop();
    for (const line of lines) {
      try {
        const event = JSON.parse(line);
        capture.packets += 1;
        capture.bytes += Number(event.bytes || 0);
        capture.internalEvents.push(event);
        // If the capture was requested as relayed, mask the peer IP in the exposed endpoint
        if (capture.routing === 'relay') {
          capture.endpoint = { ip: 'RELAY (masked)', port: event.remote_port, protocol: 'RELAY', observedAt: event.timestamp };
        } else {
          capture.endpoint = { ip: event.remote_ip, port: event.remote_port, protocol: event.protocol, observedAt: event.timestamp };
        }
      } catch { /* Ignore non-event output from the capture helper. */ }
    }
  });
  helperProcess.stderr.on('data', (chunk) => { capture.stderr += chunk.toString(); });
  helperProcess.on('error', (error) => finishCapture(capture, 'failed', `Unable to start the capture helper: ${error.message}`));
  helperProcess.on('close', (code) => {
    if (capture.status === 'stopped') return;
    if (code === 0) finishCapture(capture, 'completed');
    else finishCapture(capture, 'failed', capture.stderr.trim() || `Capture helper exited with code ${code}. Install Npcap and Scapy, then run this server as Administrator.`);
  });
  send(res, 202, { id, source: capture.source, status: capture.status, routing: capture.routing });
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'POST' && url.pathname === '/api/monitor/start') {
    try {
      const body = await readJsonBody(req);
      const routing = body.routing || 'p2p';
      return startCapture(res, routing);
    } catch (err) {
      return send(res, 400, { error: 'Invalid JSON body' });
    }
  }
  if (req.method === 'GET' && url.pathname.startsWith('/api/monitor/status/')) {
    const capture = captures.get(url.pathname.split('/').pop());
    if (!capture) return send(res, 404, { error: 'Capture not found.' });
    return send(res, 200, { id: capture.id, source: capture.source, status: capture.status, packets: capture.packets, bytes: capture.bytes, endpoint: capture.endpoint, error: capture.error, startedAt: capture.startedAt });
  }
  if (req.method === 'POST' && url.pathname.startsWith('/api/monitor/stop/')) {
    const capture = captures.get(url.pathname.split('/').pop());
    if (!capture) return send(res, 404, { error: 'Capture not found.' });
    finishCapture(capture, 'stopped');
    capture.process?.kill();
    return send(res, 200, { status: 'stopped' });
  }

  const requested = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const file = normalize(join(root, requested));
  if (!file.startsWith(root) || !existsSync(file)) { res.writeHead(404); return res.end('Not found'); }
  res.writeHead(200, { 'Content-Type': mime[extname(file)] || 'application/octet-stream' });
  createReadStream(file).pipe(res);
});

server.listen(5173, () => console.log('WhatsApp Forensic Analyzer running at http://localhost:5173'));
