/**
 * Browser-compatible SMTP client over ProxySocket.
 *
 * Implements enough of SMTP to send a plain-text email.
 * Works in both Node.js and browser environments.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

export class SmtpClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = "";
    this._waiters = [];
  }

  connect(port = 25, host = "localhost") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (chunk) => {
        this._buf += decoder.decode(chunk, { stream: true });
        this._drain();
      });
      this._sock.on("error", (err) => reject(err));
      this._sock.connect(port, host, () => {
        // wait for the 220 greeting
        this._readReply().then(resolve, reject);
      });
    });
  }

  _drain() {
    while (this._waiters.length && this._buf.includes("\r\n")) {
      // SMTP can have multi-line replies (250-... continuation, 250 ... final)
      const lines = [];
      let code = 0;
      let complete = false;
      let match;
      while ((match = this._buf.match(/^(\d{3})([ -])(.*)\r\n/))) {
        code = parseInt(match[1], 10);
        lines.push(match[3]);
        this._buf = this._buf.slice(match[0].length);
        if (match[2] === " ") { complete = true; break; }
      }
      if (!complete) break; // need more data for multi-line reply
      this._waiters.shift()({ code, lines });
    }
  }

  _readReply() {
    return new Promise((resolve) => this._waiters.push(resolve));
  }

  _command(cmd) {
    this._sock.write(encoder.encode(cmd + "\r\n"));
    return this._readReply();
  }

  ehlo(hostname = "localhost")  { return this._command(`EHLO ${hostname}`); }
  mailFrom(addr)                { return this._command(`MAIL FROM:<${addr}>`); }
  rcptTo(addr)                  { return this._command(`RCPT TO:<${addr}>`); }

  async data(body) {
    const reply = await this._command("DATA");
    if (reply.code !== 354) return reply;
    // send body, ensure it ends with \r\n.\r\n
    const msg = body.endsWith("\r\n") ? body + ".\r\n" : body + "\r\n.\r\n";
    this._sock.write(encoder.encode(msg));
    return this._readReply();
  }

  quit() {
    return this._command("QUIT").then((r) => {
      this._sock.end();
      return r;
    });
  }
}
