/**
 * Browser-compatible MySQL client over ProxySocket.
 *
 * Implements mysql_native_password auth and COM_QUERY text protocol.
 * Uses Web Crypto API (SHA-1) for authentication — works in both
 * Node.js 18+ and all modern browsers.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

async function sha1(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", data));
}

export class MysqlClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = new Uint8Array(0);
    this._waiters = [];
  }

  // ---- buffer / packet layer ----

  _append(chunk) {
    const u8 = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    const next = new Uint8Array(this._buf.length + u8.length);
    next.set(this._buf);
    next.set(u8, this._buf.length);
    this._buf = next;
  }

  _tryRead() {
    if (this._buf.length < 4) return null;
    const len = this._buf[0] | (this._buf[1] << 8) | (this._buf[2] << 16);
    if (this._buf.length < 4 + len) return null;
    const seq = this._buf[3];
    const payload = this._buf.slice(4, 4 + len);
    this._buf = this._buf.slice(4 + len);
    return { seq, payload };
  }

  _drain() {
    while (this._waiters.length) {
      const pkt = this._tryRead();
      if (!pkt) break;
      this._waiters.shift()(pkt);
    }
  }

  _read() {
    const pkt = this._tryRead();
    if (pkt) return Promise.resolve(pkt);
    return new Promise((r) => this._waiters.push(r));
  }

  _send(payload, seq) {
    const len = payload.length;
    const pkt = new Uint8Array(4 + len);
    pkt[0] = len & 0xff;
    pkt[1] = (len >> 8) & 0xff;
    pkt[2] = (len >> 16) & 0xff;
    pkt[3] = seq;
    pkt.set(payload, 4);
    this._sock.write(pkt);
  }

  // ---- connection / auth ----

  connect(port = 3306, host = "localhost", user = "root", password = "", database = "") {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (c) => { this._append(c); this._drain(); });
      this._sock.on("error", reject);
      this._sock.connect(port, host, async () => {
        try {
          const hs = await this._read();
          const info = this._parseHandshake(hs.payload);

          const scramble = new Uint8Array(20);
          scramble.set(info.auth1);
          scramble.set(info.auth2.slice(0, 12), 8);

          const token = password
            ? await this._nativeAuth(password, scramble)
            : new Uint8Array(0);

          this._sendAuth(user, token, database, hs.seq + 1);

          const resp = await this._read();
          if (resp.payload[0] === 0xff)
            throw new Error(dec.decode(resp.payload.slice(9)));
          resolve(this);
        } catch (e) { reject(e); }
      });
    });
  }

  _parseHandshake(d) {
    let o = 1; // skip protocol version byte (10)
    o = d.indexOf(0, o) + 1; // skip server version string
    o += 4; // skip connection ID
    const auth1 = d.slice(o, o + 8); o += 8;
    o += 1; // filler
    o += 2; // cap low
    o += 1; // charset
    o += 2; // status
    o += 2; // cap high
    const authLen = d[o++];
    o += 10; // reserved
    const auth2 = d.slice(o, o + Math.max(13, authLen - 8));
    return { auth1, auth2 };
  }

  async _nativeAuth(password, scramble) {
    const s1 = await sha1(enc.encode(password));
    const s2 = await sha1(s1);
    const cat = new Uint8Array(scramble.length + s2.length);
    cat.set(scramble); cat.set(s2, scramble.length);
    const s3 = await sha1(cat);
    const tok = new Uint8Array(20);
    for (let i = 0; i < 20; i++) tok[i] = s1[i] ^ s3[i];
    return tok;
  }

  _sendAuth(user, token, database, seq) {
    const userB = enc.encode(user);
    const dbB = enc.encode(database);
    const pluginB = enc.encode("mysql_native_password");
    const FLAGS = 0x00088289; // PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH | CONNECT_WITH_DB | LOCAL_FILES | LONG_PASSWORD

    const buf = new Uint8Array(32 + userB.length + 1 + 1 + token.length + dbB.length + 1 + pluginB.length + 1);
    const v = new DataView(buf.buffer);
    v.setUint32(0, FLAGS, true);
    v.setUint32(4, 0x00ffffff, true);
    buf[8] = 0x21; // utf8mb4
    let o = 32;
    buf.set(userB, o); o += userB.length; buf[o++] = 0;
    buf[o++] = token.length;
    buf.set(token, o); o += token.length;
    if (database) { buf.set(dbB, o); o += dbB.length; buf[o++] = 0; }
    buf.set(pluginB, o); o += pluginB.length; buf[o++] = 0;
    this._send(buf.slice(0, o), seq);
  }

  // ---- queries ----

  async query(sql) {
    const sqlB = enc.encode(sql);
    const payload = new Uint8Array(1 + sqlB.length);
    payload[0] = 0x03; // COM_QUERY
    payload.set(sqlB, 1);
    this._send(payload, 0);

    const header = await this._read();
    if (header.payload[0] === 0xff)
      throw new Error(dec.decode(header.payload.slice(9)));
    if (header.payload[0] === 0x00)
      return { columns: [], rows: [] }; // OK packet

    const colCount = this._lenInt(header.payload, 0).v;
    const columns = [];
    for (let i = 0; i < colCount; i++)
      columns.push(this._colName((await this._read()).payload));
    await this._read(); // EOF after columns

    const rows = [];
    while (true) {
      const pkt = await this._read();
      if (pkt.payload[0] === 0xfe && pkt.payload.length < 9) break; // EOF
      rows.push(this._textRow(pkt.payload, columns));
    }
    return { columns, rows };
  }

  // ---- LOAD DATA LOCAL INFILE (bulk data load) ----

  async loadData(sql, data) {
    const sqlB = enc.encode(sql);
    const payload = new Uint8Array(1 + sqlB.length);
    payload[0] = 0x03; // COM_QUERY
    payload.set(sqlB, 1);
    this._send(payload, 0);

    const resp = await this._read();
    if (resp.payload[0] === 0xff)
      throw new Error(dec.decode(resp.payload.slice(9)));
    if (resp.payload[0] !== 0xfb)
      throw new Error("Expected LOCAL INFILE request");

    // stream data in packets (max 0xFFFFFF each)
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    const MAX = 0xffffff;
    let seq = resp.seq + 1;
    for (let i = 0; i < bytes.length; i += MAX) {
      this._send(bytes.slice(i, Math.min(i + MAX, bytes.length)), seq++);
    }
    // empty packet signals EOF
    this._send(new Uint8Array(0), seq);

    const ok = await this._read();
    if (ok.payload[0] === 0xff)
      throw new Error(dec.decode(ok.payload.slice(9)));
  }

  // ---- length-encoded helpers ----

  _lenInt(d, o) {
    const b = d[o];
    if (b < 0xfb) return { v: b, o: o + 1 };
    if (b === 0xfb) return { v: null, o: o + 1 };
    if (b === 0xfc) return { v: d[o+1] | (d[o+2] << 8), o: o + 3 };
    if (b === 0xfd) return { v: d[o+1] | (d[o+2] << 8) | (d[o+3] << 16), o: o + 4 };
    return { v: d[o+1] | (d[o+2] << 8) | (d[o+3] << 16) | (d[o+4] << 24), o: o + 9 };
  }

  _lenStr(d, o) {
    const { v: len, o: start } = this._lenInt(d, o);
    if (len === null) return { v: null, o: start };
    return { v: dec.decode(d.slice(start, start + len)), o: start + len };
  }

  _colName(d) {
    let o = 0;
    for (let i = 0; i < 4; i++) o = this._lenStr(d, o).o; // skip catalog, schema, table, orgTable
    return this._lenStr(d, o).v; // name
  }

  _textRow(d, columns) {
    const row = {};
    let o = 0;
    for (const col of columns) {
      const { v, o: next } = this._lenStr(d, o);
      row[col] = v;
      o = next;
    }
    return row;
  }

  close() {
    this._send(new Uint8Array([0x01]), 0); // COM_QUIT
    this._sock.end();
  }
}
