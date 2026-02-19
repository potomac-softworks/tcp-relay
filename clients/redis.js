/**
 * Browser-compatible Redis client over ProxySocket.
 *
 * Implements enough of the RESP protocol to do basic key/value ops.
 * Works in both Node.js and browser environments.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function encode(...args) {
  const parts = [`*${args.length}\r\n`];
  for (const a of args) {
    const s = String(a);
    parts.push(`$${encoder.encode(s).length}\r\n${s}\r\n`);
  }
  return encoder.encode(parts.join(""));
}

export class RedisClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = "";
    this._waiters = [];
  }

  connect(port = 6379, host = "localhost") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (chunk) => {
        this._buf += decoder.decode(chunk, { stream: true });
        this._drain();
      });
      this._sock.on("error", (err) => reject(err));
      this._sock.connect(port, host, () => resolve(this));
    });
  }

  _drain() {
    while (this._waiters.length && this._buf.length) {
      const result = this._parse();
      if (result === undefined) break;
      this._waiters.shift()(result);
    }
  }

  _parse() {
    const nl = this._buf.indexOf("\r\n");
    if (nl === -1) return undefined;
    const type = this._buf[0];
    const line = this._buf.slice(1, nl);

    if (type === "+") {
      this._buf = this._buf.slice(nl + 2);
      return line;
    }
    if (type === "-") {
      this._buf = this._buf.slice(nl + 2);
      return new Error(line);
    }
    if (type === ":") {
      this._buf = this._buf.slice(nl + 2);
      return parseInt(line, 10);
    }
    if (type === "$") {
      const len = parseInt(line, 10);
      if (len === -1) {
        this._buf = this._buf.slice(nl + 2);
        return null;
      }
      const start = nl + 2;
      const end = start + len + 2; // includes trailing \r\n
      if (this._buf.length < end) return undefined; // need more data
      const data = this._buf.slice(start, start + len);
      this._buf = this._buf.slice(end);
      return data;
    }
    if (type === "*") {
      // For simplicity, we don't handle arrays — our commands only return
      // simple strings, integers, or bulk strings.
      this._buf = this._buf.slice(nl + 2);
      return null;
    }
    // Unknown type — skip line
    this._buf = this._buf.slice(nl + 2);
    return null;
  }

  _command(...args) {
    return new Promise((resolve) => {
      this._waiters.push(resolve);
      const bytes = encode(...args);
      this._sock.write(bytes);
    });
  }

  ping()           { return this._command("PING"); }
  set(key, value)  { return this._command("SET", key, value); }
  get(key)         { return this._command("GET", key); }
  del(key)         { return this._command("DEL", key); }

  quit() {
    return this._command("QUIT").then((r) => {
      this._sock.end();
      return r;
    });
  }
}
