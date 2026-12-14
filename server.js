const http = require('http');
const net = require('net');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT || 8080);
const UUID = (process.env.UUID || '').trim().toLowerCase();
const HOST_US = (process.env.HOST_US || '').trim();
const HOST_SG = (process.env.HOST_SG || '').trim();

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

    remote = net.connect(port, host, () => {
      // VLESS response: version + addonLen(0)
      if (ws.readyState === ws.OPEN) ws.send(Buffer.from([version, 0]));
      if (payload.length) remote.write(payload);
    });
    remote.on('data', (d) => {
      if (ws.readyState === ws.OPEN) ws.send(d);
    });
    remote.on('error', closeAll);
    remote.on('close', () => { try { ws.close(); } catch {} });
  });

  ws.on('close', () => { if (remote) remote.destroy(); });
  ws.on('error', closeAll);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
