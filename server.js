import http from "http";
import net from "net";
import { WebSocketServer } from "ws";

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  if (req.url === "/health") return res.writeHead(200).end("ok");
  res.writeHead(426).end("upgrade to websocket: /host:port");
});

// Parse /host:port or /proto://host:port
function parseTarget(url) {
  const m = url.match(/^\/(?:[a-z]+:\/\/)?([^/:]+):(\d+)/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  if (!parseTarget(req.url)) {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
});

wss.on("connection", (ws, req) => {
  const { host, port } = parseTarget(req.url);

  console.log(`connect ${host}:${port}`);
  const tcp = net.createConnection(port, host);

  tcp.on("connect", () => {
    ws.send(JSON.stringify({ type: "connected" }));
  });

  tcp.on("data", (chunk) => {
    if (ws.readyState === ws.OPEN) ws.send(chunk);
  });

  tcp.on("error", (err) => {
    console.log(`error ${host}:${port} — ${err.message}`);
    try { ws.send(JSON.stringify({ type: "error", message: err.message })); } catch {}
    ws.close();
  });

  tcp.on("close", () => ws.close());

  ws.on("message", (data) => {
    if (!tcp.write(data)) {
      ws.pause();
      tcp.once("drain", () => ws.resume());
    }
  });

  ws.on("close", () => {
    console.log(`disconnect ${host}:${port}`);
    tcp.destroy();
  });
  ws.on("error", () => tcp.destroy());
});

const PORT = process.env.PORT || 3100;
server.listen(PORT, () => console.log(`tcp-proxy listening on :${PORT}`));
