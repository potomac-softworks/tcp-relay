/**
 * Thin text-oriented TCP wrapper over ProxySocket.
 *
 * Useful for any line/text protocol (echo, SMTP, telnet, etc.).
 * Works in both Node.js and browser environments.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

export class TelnetClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._chunks = [];
    this._waiters = [];
  }

  connect(port, host = "localhost") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (chunk) => {
        if (this._waiters.length) this._waiters.shift()(chunk);
        else this._chunks.push(chunk);
      });
      this._sock.on("error", (err) => reject(err));
      this._sock.connect(port, host, () => resolve(this));
    });
  }

  send(text) {
    this._sock.write(encoder.encode(text));
  }

  sendBytes(uint8arr) {
    this._sock.write(uint8arr);
  }

  receive() {
    if (this._chunks.length) {
      return Promise.resolve(this._chunks.shift());
    }
    return new Promise((resolve) => this._waiters.push(resolve));
  }

  close() {
    this._sock.end();
  }
}
