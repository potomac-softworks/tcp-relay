/**
 * ProxySocket — drop-in net.Socket replacement over WebSocket
 *
 * The proxy server bridges WebSocket ↔ TCP, so this class bridges
 * the net.Socket API ↔ WebSocket. Libraries that accept a `sock`
 * or `socket` option (like ssh2) work without modification.
 *
 *   import { ProxySocket } from './lib/proxy-socket.js';
 *
 *   // Default proxy URL, specify host:port via connect()
 *   const sock = new ProxySocket();
 *   sock.connect(22, 'example.com');
 *
 *   // Custom proxy URL
 *   const sock = new ProxySocket('wss://myproxy.com');
 *   sock.connect(22, 'example.com');
 */

class Emitter {
  constructor() { this._e = {}; }
  on(ev, fn)   { (this._e[ev] ||= []).push(fn); return this; }
  off(ev, fn)  { this._e[ev] = (this._e[ev] || []).filter(f => f !== fn && f._w !== fn); return this; }
  once(ev, fn) { const w = (...a) => { this.off(ev, w); fn(...a); }; w._w = fn; return this.on(ev, w); }
  emit(ev, ...a) { for (const fn of this._e[ev] || []) fn(...a); }
  removeAllListeners(ev) { ev ? delete this._e[ev] : this._e = {}; return this; }
  addListener(ev, fn)    { return this.on(ev, fn); }
  removeListener(ev, fn) { return this.off(ev, fn); }
}

function toBytes(data, encoding) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof data === "string") {
    if (encoding === "base64") {
      const bin = atob(data);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }
    return new TextEncoder().encode(data);
  }
  if (Array.isArray(data)) return new Uint8Array(data);
  return new Uint8Array(0);
}

export class ProxySocket extends Emitter {
  constructor(proxyUrl = "ws://localhost:3100") {
    super();
    this._proxyUrl = proxyUrl.replace(/\/$/, "");
    this._ws = null;
    this._destroyed = false;
    this._connected = false;

    // net.Socket compat
    this.readable = true;
    this.writable = true;
    this._readableState = { ended: false };
    this._writableState = { ended: false };
    this.remoteAddress = null;
    this.remotePort = null;
    this.localAddress = "0.0.0.0";
    this.localPort = 0;
  }

  /**
   * connect(port, host?, cb?)
   * connect({ port, host? }, cb?)
   */
  connect(...args) {
    let port, host, cb;
    if (typeof args[0] === "object") {
      ({ port, host = "127.0.0.1" } = args[0]);
      cb = args[1];
    } else {
      port = args[0];
      host = typeof args[1] === "string" ? args[1] : "127.0.0.1";
      cb = typeof args[args.length - 1] === "function" ? args[args.length - 1] : null;
    }

    if (cb) this.once("connect", cb);
    this.remoteAddress = host;
    this.remotePort = port;

    const wsUrl = `${this._proxyUrl}/${host}:${port}`;
    this._ws = new WebSocket(wsUrl);
    this._ws.binaryType = "arraybuffer";

    this._ws.onmessage = (ev) => {
      // Text frames are control messages, binary frames are data
      if (typeof ev.data === "string") {
        const msg = JSON.parse(ev.data);
        if (msg.type === "connected") {
          this._connected = true;
          this.emit("connect");
          this.emit("ready");
        } else if (msg.type === "error") {
          this.emit("error", new Error(msg.message));
        }
      } else {
        const buf = typeof Buffer !== "undefined"
          ? Buffer.from(ev.data)
          : new Uint8Array(ev.data);
        this.emit("data", buf);
      }
    };

    this._ws.onclose = () => {
      if (!this._destroyed) {
        this._cleanup();
        this.emit("close", false);
      }
    };

    this._ws.onerror = () => {
      if (!this._destroyed) {
        this.emit("error", new Error("websocket error"));
        this._cleanup();
        this.emit("close", true);
      }
    };

    return this;
  }

  write(data, encoding, cb) {
    if (typeof encoding === "function") { cb = encoding; encoding = undefined; }
    if (this._destroyed || !this._ws || this._ws.readyState !== WebSocket.OPEN) {
      const err = new Error("socket is closed");
      if (cb) cb(err); else this.emit("error", err);
      return false;
    }

    const bytes = toBytes(data, encoding);
    this._ws.send(bytes);
    if (cb) cb(null);
    return true;
  }

  end(data, encoding, cb) {
    if (typeof data === "function") { cb = data; data = null; }
    if (data != null) this.write(data, encoding);
    this.writable = false;
    if (this._ws && this._ws.readyState === WebSocket.OPEN) this._ws.close();
    this._cleanup();
    if (cb) cb();
    return this;
  }

  destroy(err) {
    if (this._destroyed) return this;
    this._destroyed = true;
    if (this._ws) this._ws.close();
    this._cleanup();
    if (err) this.emit("error", err);
    this.emit("close", !!err);
    return this;
  }

  _cleanup() {
    this._destroyed = true;
    this._connected = false;
    this.readable = false;
    this.writable = false;
    this._readableState.ended = true;
    this._writableState.ended = true;
    this._ws = null;
  }

  // --- Stubs for net.Socket compat ---
  setEncoding()  { return this; }
  setKeepAlive() { return this; }
  setNoDelay()   { return this; }
  setTimeout()   { return this; }
  ref()          { return this; }
  unref()        { return this; }
  pause()        { return this; }
  resume()       { return this; }

  get destroyed()  { return this._destroyed; }
  get connecting() { return !this._connected && !this._destroyed; }
}

/**
 * Factory — mimics require('net').connect()
 */
export function connect(proxyUrl, ...args) {
  return new ProxySocket(proxyUrl).connect(...args);
}

export default { Socket: ProxySocket, connect, createConnection: connect };
