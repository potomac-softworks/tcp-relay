/**
 * Browser-compatible PostgreSQL client over ProxySocket.
 *
 * Implements cleartext password auth and the Simple Query protocol.
 * All integers are big-endian (network byte order).
 * Works in both Node.js and modern browsers.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

export class PostgresClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = new Uint8Array(0);
    this._waiters = [];
  }

  // ---- buffer / message layer ----

  _append(chunk) {
    const u8 = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    const next = new Uint8Array(this._buf.length + u8.length);
    next.set(this._buf);
    next.set(u8, this._buf.length);
    this._buf = next;
  }

  _tryRead() {
    if (this._buf.length < 5) return null;
    const type = this._buf[0];
    const v = new DataView(this._buf.buffer, this._buf.byteOffset, this._buf.length);
    const len = v.getInt32(1); // includes itself (4) but not type byte
    if (this._buf.length < 1 + len) return null;
    const body = this._buf.slice(5, 1 + len);
    this._buf = this._buf.slice(1 + len);
    return { type, body };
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

  _send(data) { this._sock.write(data); }

  // ---- message builders ----

  _startupMsg(user, database) {
    const params = enc.encode(
      `user\0${user}\0database\0${database}\0client_encoding\0UTF8\0\0`
    );
    const buf = new Uint8Array(8 + params.length);
    const v = new DataView(buf.buffer);
    v.setInt32(0, buf.length); // length includes itself
    v.setInt16(4, 3); // protocol major
    v.setInt16(6, 0); // protocol minor
    buf.set(params, 8);
    return buf;
  }

  _passwordMsg(password) {
    const pw = enc.encode(password + "\0");
    const buf = new Uint8Array(5 + pw.length);
    buf[0] = 0x70; // 'p'
    new DataView(buf.buffer).setInt32(1, 4 + pw.length);
    buf.set(pw, 5);
    return buf;
  }

  _queryMsg(sql) {
    const s = enc.encode(sql + "\0");
    const buf = new Uint8Array(5 + s.length);
    buf[0] = 0x51; // 'Q'
    new DataView(buf.buffer).setInt32(1, 4 + s.length);
    buf.set(s, 5);
    return buf;
  }

  _terminateMsg() {
    const buf = new Uint8Array(5);
    buf[0] = 0x58; // 'X'
    new DataView(buf.buffer).setInt32(1, 4);
    return buf;
  }

  // ---- connection ----

  connect(port = 5432, host = "localhost", user = "postgres", password = "", database = user) {
    return new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (c) => { this._append(c); this._drain(); });
      this._sock.on("error", reject);
      this._sock.connect(port, host, async () => {
        try {
          this._send(this._startupMsg(user, database));

          while (true) {
            const msg = await this._read();
            const t = String.fromCharCode(msg.type);
            if (t === "R") {
              const code = new DataView(msg.body.buffer, msg.body.byteOffset, msg.body.length).getInt32(0);
              if (code === 0) continue; // AuthOK
              if (code === 3) { this._send(this._passwordMsg(password)); continue; }
              throw new Error(`Unsupported auth method: ${code}`);
            }
            if (t === "S" || t === "K" || t === "N") continue; // ParameterStatus, BackendKeyData, Notice
            if (t === "Z") { resolve(this); return; } // ReadyForQuery
            if (t === "E") throw new Error(this._errMsg(msg.body));
          }
        } catch (e) { reject(e); }
      });
    });
  }

  // ---- queries ----

  async query(sql) {
    this._send(this._queryMsg(sql));

    let columns = [];
    const rows = [];

    while (true) {
      const msg = await this._read();
      const t = String.fromCharCode(msg.type);
      if (t === "T") columns = this._parseRowDesc(msg.body);
      else if (t === "D") rows.push(this._parseDataRow(msg.body, columns));
      else if (t === "C" || t === "I") continue; // CommandComplete, EmptyQuery
      else if (t === "Z") break; // ReadyForQuery
      else if (t === "E") {
        const err = this._errMsg(msg.body);
        while (String.fromCharCode((await this._read()).type) !== "Z");
        throw new Error(err);
      }
    }
    return { columns, rows };
  }

  // ---- COPY FROM STDIN (bulk data load) ----

  async copyFrom(sql, data) {
    this._send(this._queryMsg(sql));

    // wait for CopyInResponse ('G')
    while (true) {
      const msg = await this._read();
      const t = String.fromCharCode(msg.type);
      if (t === "G") break;
      if (t === "E") {
        while (String.fromCharCode((await this._read()).type) !== "Z");
        throw new Error(this._errMsg(msg.body));
      }
    }

    // send CopyData ('d')
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    const cd = new Uint8Array(5 + bytes.length);
    cd[0] = 0x64; // 'd'
    new DataView(cd.buffer).setInt32(1, 4 + bytes.length);
    cd.set(bytes, 5);
    this._send(cd);

    // send CopyDone ('c')
    const done = new Uint8Array(5);
    done[0] = 0x63; // 'c'
    new DataView(done.buffer).setInt32(1, 4);
    this._send(done);

    // wait for CommandComplete + ReadyForQuery
    while (true) {
      const msg = await this._read();
      const t = String.fromCharCode(msg.type);
      if (t === "Z") break;
      if (t === "E") {
        while (String.fromCharCode((await this._read()).type) !== "Z");
        throw new Error(this._errMsg(msg.body));
      }
    }
  }

  // ---- parsers ----

  _parseRowDesc(body) {
    const v = new DataView(body.buffer, body.byteOffset, body.length);
    const n = v.getInt16(0);
    const cols = [];
    let o = 2;
    for (let i = 0; i < n; i++) {
      const end = body.indexOf(0, o);
      cols.push(dec.decode(body.slice(o, end)));
      o = end + 1 + 18; // skip tableOID(4)+colIdx(2)+typeOID(4)+typeSize(2)+typeMod(4)+format(2)
    }
    return cols;
  }

  _parseDataRow(body, columns) {
    const v = new DataView(body.buffer, body.byteOffset, body.length);
    const n = v.getInt16(0);
    const row = {};
    let o = 2;
    for (let i = 0; i < n; i++) {
      const len = v.getInt32(o); o += 4;
      if (len === -1) row[columns[i]] = null;
      else { row[columns[i]] = dec.decode(body.slice(o, o + len)); o += len; }
    }
    return row;
  }

  _errMsg(body) {
    let o = 0, msg = "PostgreSQL error";
    while (o < body.length && body[o] !== 0) {
      const field = String.fromCharCode(body[o++]);
      const end = body.indexOf(0, o);
      if (field === "M") msg = dec.decode(body.slice(o, end));
      o = end + 1;
    }
    return msg;
  }

  close() {
    this._send(this._terminateMsg());
    this._sock.end();
  }
}
