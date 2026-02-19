/**
 * Browser-compatible POP3 client over ProxySocket.
 *
 * Implements enough of POP3 to authenticate, list, retrieve, and delete mail.
 * Works in both Node.js and browser environments.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

export class Pop3Client {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = "";
    this._waiters = [];
  }

  connect(port = 110, host = "localhost") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (chunk) => {
        this._buf += decoder.decode(chunk, { stream: true });
        this._drain();
      });
      this._sock.on("error", (err) => reject(err));
      this._sock.connect(port, host, () => {
        // wait for the +OK greeting
        this._readReply().then(resolve, reject);
      });
    });
  }

  _drain() {
    while (this._waiters.length) {
      const { multi, resolve } = this._waiters[0];

      if (multi) {
        // multi-line: first line is +OK/-ERR, then lines until lone ".\r\n"
        const firstNl = this._buf.indexOf("\r\n");
        if (firstNl === -1) return;
        const firstLine = this._buf.slice(0, firstNl);
        if (firstLine.startsWith("-ERR")) {
          this._buf = this._buf.slice(firstNl + 2);
          this._waiters.shift();
          resolve({ ok: false, status: firstLine });
          continue;
        }
        const terminator = "\r\n.\r\n";
        const endIdx = this._buf.indexOf(terminator);
        if (endIdx === -1) return; // need more data
        const block = this._buf.slice(firstNl + 2, endIdx);
        this._buf = this._buf.slice(endIdx + terminator.length);
        this._waiters.shift();
        resolve({ ok: true, status: firstLine, body: block });
      } else {
        // single-line response
        const nl = this._buf.indexOf("\r\n");
        if (nl === -1) return;
        const line = this._buf.slice(0, nl);
        this._buf = this._buf.slice(nl + 2);
        this._waiters.shift();
        resolve({ ok: line.startsWith("+OK"), status: line });
      }
    }
  }

  _readReply(multi = false) {
    return new Promise((resolve) => this._waiters.push({ multi, resolve }));
  }

  _command(cmd, multi = false) {
    this._sock.write(encoder.encode(cmd + "\r\n"));
    return this._readReply(multi);
  }

  user(name)  { return this._command(`USER ${name}`); }
  pass(pw)    { return this._command(`PASS ${pw}`); }
  stat()      { return this._command("STAT"); }
  list()      { return this._command("LIST", true); }
  retr(n)     { return this._command(`RETR ${n}`, true); }
  dele(n)     { return this._command(`DELE ${n}`); }

  quit() {
    return this._command("QUIT").then((r) => {
      this._sock.end();
      return r;
    });
  }
}
