#!/usr/bin/env node
import http from "http";
import net from "net";
import { WebSocketServer } from "ws";

const listenPort = process.argv[2] || process.env.PORT || 3100;
const prefix = process.argv[3] || process.env.PATH_PREFIX || "";

function parseTarget(url) {
  const path = prefix && url.startsWith(prefix) ? url.slice(prefix.length) : url;
  const m = path.match(/^\/(?:[a-z]+:\/\/)?([^/:]+):(\d+)/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  if (req.url === "/health") return res.writeHead(200).end("ok");
  res.writeHead(426).end("upgrade to websocket: " + prefix + "/host:port");
});

const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const target = parseTarget(req.url);
  if (!target) {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, target));
});

wss.on("connection", (ws, { host, port }) => {
  console.log(`connect ${host}:${port}`);
  const tcp = net.createConnection(port, host);

  tcp.on("connect", () => ws.send(JSON.stringify({ type: "connected" })));
  tcp.on("close", () => ws.close());
  tcp.on("data", (chunk) => {
    if (ws.readyState === ws.OPEN) ws.send(chunk);
  });
  tcp.on("error", (err) => {
    console.log(`error ${host}:${port} — ${err.message}`);
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify({ type: "error", message: err.message }));
    ws.close();
  });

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

server.listen(listenPort, () => console.log(`web-tcp listening on :${listenPort}${prefix ? " path=" + prefix : ""}`));
