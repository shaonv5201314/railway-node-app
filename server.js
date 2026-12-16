const http = require('http');
const net = require('net');
const dns = require('dns').promises;
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT || 8080);
const UUID = (process.env.UUID || '').trim().toLowerCase();
const HOST_US = (process.env.HOST_US || '').trim();
const HOST_SG = (process.env.HOST_SG || '').trim();
// Optional borrowed-exit landings, comma-separated host:port list.
// When set, TLS traffic to Cloudflare-fronted targets is relayed via a
// landing host so the target sees the landing IP. Everything else is direct.
const LANDINGS = (process.env.PROXYIP || '')
  .split(',').map((s) => s.trim()).filter(Boolean)
  .map((s) => {
    const i = s.lastIndexOf(':');
    return i > 0
      ? { host: s.slice(0, i), port: Number(s.slice(i + 1)) || 443 }
      : { host: s, port: 443 };
  });

// Cloudflare IPv4 ranges (https://www.cloudflare.com/ips-v4)
const CF_CIDRS = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
];

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

function ipInCidr(ip, cidr) {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const ipInt = ipv4ToInt(ip);
  const baseInt = ipv4ToInt(base);
  if (ipInt === null || baseInt === null) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function isCloudflareIp(ip) {
  return CF_CIDRS.some((cidr) => ipInCidr(ip, cidr));
}

async function isCloudflareHost(host) {
  if (net.isIP(host)) return net.isIPv4(host) && isCloudflareIp(host);
  try {
    const records = await Promise.race([
      dns.lookup(host, { all: true, family: 4 }),
      new Promise((_, reject) => setTimeout(() => reject(new Error('dns timeout')), 3000)),
    ]);
    return records.some((r) => isCloudflareIp(r.address));
  } catch {
    return false;
  }
}

function dial(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('dial timeout'));
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

let landingCursor = 0;
async function openRemote(host, port) {
  if (LANDINGS.length && port === 443 && (await isCloudflareHost(host))) {
    const start = landingCursor++ % LANDINGS.length;
    for (let i = 0; i < LANDINGS.length; i++) {
      const landing = LANDINGS[(start + i) % LANDINGS.length];
      try {
        return await dial(landing.host, landing.port, 4000);
      } catch { /* try next landing, then direct */ }
    }
  }
  return dial(host, port, 10000);
}

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

function vlessLink(host, name) {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    type: 'ws',
    host,
    path: '/ws',
    sni: host,
  });
  return `vless://${UUID}@${host}:443?${params.toString()}#${encodeURIComponent(name)}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    if (!UUID_BYTES || !HOST_US || !HOST_SG) {
      res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not configured');
      return;
    }
    const links = [
      vlessLink(HOST_US, '美国加利福尼亚机房'),
      vlessLink(HOST_SG, '新加坡机房'),
    ].join('\n');
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(Buffer.from(links, 'utf8').toString('base64'));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

wss.on('connection', (ws) => {
  let buffer = Buffer.alloc(0);
  let remote = null;
  let headerDone = false;
  let closed = false;
  const pending = [];

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch {}
    if (remote) remote.destroy();
  };

  ws.on('message', (data) => {
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (headerDone) {
      if (remote && !remote.destroyed) remote.write(chunk);
      else pending.push(chunk);
      return;
    }
    buffer = Buffer.concat([buffer, chunk]);
    // VLESS header: version(1) uuid(16) addonLen(1) addon command(1) port(2) addrType(1) addr
    if (buffer.length < 18) return;
    const version = buffer[0];
    const uuid = buffer.subarray(1, 17);
    if (!UUID_BYTES || !uuid.equals(UUID_BYTES)) return closeAll();
    const addonLen = buffer[17];
    const headerBase = 18 + addonLen;
    if (buffer.length < headerBase + 4) return;
    const command = buffer[headerBase];
    if (command !== 1) return closeAll(); // TCP only
    const port = buffer.readUInt16BE(headerBase + 1);
    const addrType = buffer[headerBase + 3];
    let offset = headerBase + 4;
    let host;
    if (addrType === 1) { // IPv4
      if (buffer.length < offset + 4) return;
      host = [...buffer.subarray(offset, offset + 4)].join('.');
      offset += 4;
    } else if (addrType === 2) { // domain
      if (buffer.length < offset + 1) return;
      const len = buffer[offset];
      if (buffer.length < offset + 1 + len) return;
      host = buffer.subarray(offset + 1, offset + 1 + len).toString('utf8');
      offset += 1 + len;
    } else if (addrType === 3) { // IPv6
      if (buffer.length < offset + 16) return;
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(buffer.readUInt16BE(offset + i).toString(16));
      host = parts.join(':');
      offset += 16;
    } else {
      return closeAll();
    }
    const payload = buffer.subarray(offset);
    headerDone = true;
    buffer = Buffer.alloc(0);
    if (payload.length) pending.push(Buffer.from(payload));

    openRemote(host, port).then((socket) => {
      if (closed) {
        socket.destroy();
        return;
      }
      remote = socket;
      if (ws.readyState === ws.OPEN) ws.send(Buffer.from([version, 0]));
      for (const chunk of pending.splice(0)) remote.write(chunk);
      remote.on('data', (d) => {
        if (ws.readyState === ws.OPEN) ws.send(d);
      });
      remote.on('error', closeAll);
      remote.on('close', () => { try { ws.close(); } catch {} });
    }).catch(closeAll);
  });

  ws.on('close', () => { if (remote) remote.destroy(); });
  ws.on('error', closeAll);
});

if (require.main === module) {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`listening on ${PORT}, landings=${LANDINGS.length}`);
  });
}

module.exports = { isCloudflareIp, ipInCidr, LANDINGS };
