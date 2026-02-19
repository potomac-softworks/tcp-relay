/**
 * Browser-compatible DNS resolver over ProxySocket (DNS over TCP).
 *
 * DNS over TCP wraps the standard DNS message with a 2-byte length prefix.
 * Supports A, AAAA, CNAME, MX, TXT, NS, and SOA record types.
 * Works in both Node.js and modern browsers.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const dec = new TextDecoder();

const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28 };
const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));

export class DnsClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = new Uint8Array(0);
    this._waiters = [];
  }

  _append(chunk) {
    const u8 = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    const next = new Uint8Array(this._buf.length + u8.length);
    next.set(this._buf);
    next.set(u8, this._buf.length);
    this._buf = next;
  }

  _tryRead() {
    // DNS over TCP: [2-byte BE length][DNS message]
    if (this._buf.length < 2) return null;
    const len = (this._buf[0] << 8) | this._buf[1];
    if (this._buf.length < 2 + len) return null;
    const msg = this._buf.slice(2, 2 + len);
    this._buf = this._buf.slice(2 + len);
    return msg;
  }

  _drain() {
    while (this._waiters.length) {
      const msg = this._tryRead();
      if (!msg) break;
      this._waiters.shift()(msg);
    }
  }

  _read() {
    const msg = this._tryRead();
    if (msg) return Promise.resolve(msg);
    return new Promise((r) => this._waiters.push(r));
  }

  connect(port = 53, host = "8.8.8.8") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (c) => { this._append(c); this._drain(); });
      this._sock.on("error", reject);
      this._sock.connect(port, host, () => resolve(this));
    });
  }

  async resolve(name, type = "A") {
    const typeCode = TYPE[type.toUpperCase()] || 1;
    const id = (Math.random() * 0xffff) & 0xffff;
    const query = this._buildQuery(id, name, typeCode);

    // TCP wrap: 2-byte length prefix
    const wrapped = new Uint8Array(2 + query.length);
    wrapped[0] = (query.length >> 8) & 0xff;
    wrapped[1] = query.length & 0xff;
    wrapped.set(query, 2);
    this._sock.write(wrapped);

    const resp = await this._read();
    return this._parseResponse(resp);
  }

  close() { this._sock.end(); }

  // ---- build query ----

  _buildQuery(id, name, type) {
    const labels = this._encodeLabels(name);
    // header (12) + question (labels + 4)
    const buf = new Uint8Array(12 + labels.length + 4);
    const v = new DataView(buf.buffer);
    v.setUint16(0, id);       // ID
    v.setUint16(2, 0x0100);   // flags: standard query, recursion desired
    v.setUint16(4, 1);        // QDCOUNT = 1
    // ANCOUNT, NSCOUNT, ARCOUNT = 0
    buf.set(labels, 12);
    const qOff = 12 + labels.length;
    v.setUint16(qOff, type);  // QTYPE
    v.setUint16(qOff + 2, 1); // QCLASS = IN
    return buf;
  }

  _encodeLabels(name) {
    const parts = name.split(".");
    const bytes = [];
    for (const p of parts) {
      bytes.push(p.length);
      for (let i = 0; i < p.length; i++) bytes.push(p.charCodeAt(i));
    }
    bytes.push(0); // root label
    return new Uint8Array(bytes);
  }

  // ---- parse response ----

  _parseResponse(buf) {
    const v = new DataView(buf.buffer, buf.byteOffset, buf.length);
    const qdcount = v.getUint16(4);
    const ancount = v.getUint16(6);
    let o = 12;

    // skip questions
    for (let i = 0; i < qdcount; i++) {
      o = this._skipName(buf, o);
      o += 4; // QTYPE + QCLASS
    }

    // parse answers
    const answers = [];
    for (let i = 0; i < ancount; i++) {
      const { name, offset } = this._readName(buf, o);
      o = offset;
      const rtype = v.getUint16(o); o += 2;
      o += 2; // class
      const ttl = v.getUint32(o); o += 4;
      const rdlen = v.getUint16(o); o += 2;
      const rdata = this._readRData(buf, o, rtype, rdlen);
      answers.push({ name, type: TYPE_NAME[rtype] || rtype, ttl, data: rdata });
      o += rdlen;
    }
    return answers;
  }

  _readRData(buf, o, type, len) {
    if (type === TYPE.A && len === 4)
      return `${buf[o]}.${buf[o+1]}.${buf[o+2]}.${buf[o+3]}`;
    if (type === TYPE.AAAA && len === 16) {
      const parts = [];
      for (let i = 0; i < 16; i += 2)
        parts.push(((buf[o+i] << 8) | buf[o+i+1]).toString(16));
      return parts.join(":");
    }
    if (type === TYPE.CNAME || type === TYPE.NS)
      return this._readName(buf, o).name;
    if (type === TYPE.MX) {
      const pref = (buf[o] << 8) | buf[o+1];
      const exchange = this._readName(buf, o + 2).name;
      return { priority: pref, exchange };
    }
    if (type === TYPE.TXT) {
      const strings = [];
      let p = o, end = o + len;
      while (p < end) {
        const slen = buf[p++];
        strings.push(dec.decode(buf.slice(p, p + slen)));
        p += slen;
      }
      return strings.join("");
    }
    // fallback: hex
    return Array.from(buf.slice(o, o + len)).map(b => b.toString(16).padStart(2, "0")).join("");
  }

  // ---- name encoding (with pointer compression) ----

  _readName(buf, offset) {
    const labels = [];
    let o = offset, jumped = false, end = offset;
    while (buf[o] !== 0) {
      if ((buf[o] & 0xc0) === 0xc0) {
        // pointer
        if (!jumped) end = o + 2;
        o = ((buf[o] & 0x3f) << 8) | buf[o + 1];
        jumped = true;
      } else {
        const len = buf[o++];
        labels.push(dec.decode(buf.slice(o, o + len)));
        o += len;
      }
    }
    if (!jumped) end = o + 1;
    return { name: labels.join("."), offset: end };
  }

  _skipName(buf, o) {
    while (buf[o] !== 0) {
      if ((buf[o] & 0xc0) === 0xc0) return o + 2; // pointer
      o += buf[o] + 1;
    }
    return o + 1;
  }
}
