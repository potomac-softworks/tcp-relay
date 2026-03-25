/**
 * Browser-compatible MongoDB client over ProxySocket.
 *
 * Implements a minimal BSON codec and OP_MSG (opcode 2013) wire protocol.
 * Supports SCRAM-SHA-256 authentication via Web Crypto API.
 * Works in both Node.js and modern browsers.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

// ---- BSON serialization ----

const enc = new TextEncoder();
const dec = new TextDecoder();

function cstring(s) {
  const b = enc.encode(s);
  const r = new Uint8Array(b.length + 1);
  r.set(b);
  // last byte is already 0x00
  return r;
}

function i32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, n, true);
  return b;
}

function f64le(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setFloat64(0, n, true);
  return b;
}

function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** Marker class for BSON binary (type 0x05). */
export class BsonBinary {
  constructor(data, subtype = 0x00) {
    this.data = data instanceof Uint8Array ? data : new Uint8Array(data);
    this.subtype = subtype;
  }
}

function serializeElement(key, val) {
  const keyBytes = cstring(key);
  if (val === null || val === undefined) {
    return concat(new Uint8Array([0x0a]), keyBytes);
  }
  if (typeof val === "boolean") {
    return concat(new Uint8Array([0x08]), keyBytes, new Uint8Array([val ? 1 : 0]));
  }
  if (typeof val === "number") {
    if (Number.isInteger(val) && val >= -2147483648 && val <= 2147483647) {
      return concat(new Uint8Array([0x10]), keyBytes, i32le(val));
    }
    return concat(new Uint8Array([0x01]), keyBytes, f64le(val));
  }
  if (typeof val === "string") {
    const sb = enc.encode(val);
    return concat(new Uint8Array([0x02]), keyBytes, i32le(sb.length + 1), sb, new Uint8Array([0]));
  }
  if (val instanceof BsonBinary) {
    return concat(
      new Uint8Array([0x05]), keyBytes,
      i32le(val.data.length), new Uint8Array([val.subtype]), val.data
    );
  }
  if (Array.isArray(val)) {
    const doc = {};
    for (let i = 0; i < val.length; i++) doc[String(i)] = val[i];
    const inner = serializeDoc(doc);
    return concat(new Uint8Array([0x04]), keyBytes, inner);
  }
  if (typeof val === "object") {
    const inner = serializeDoc(val);
    return concat(new Uint8Array([0x03]), keyBytes, inner);
  }
  // fallback: skip
  return new Uint8Array(0);
}

function serializeDoc(obj) {
  const parts = [];
  for (const key of Object.keys(obj)) {
    parts.push(serializeElement(key, obj[key]));
  }
  const body = parts.length ? concat(...parts) : new Uint8Array(0);
  // size (4) + body + terminator (1)
  const size = 4 + body.length + 1;
  return concat(i32le(size), body, new Uint8Array([0]));
}

export function bsonSerialize(doc) {
  return serializeDoc(doc);
}

// ---- BSON deserialization ----

function readInt32(buf, o) {
  return new DataView(buf.buffer, buf.byteOffset).getInt32(o, true);
}

function readUInt32(buf, o) {
  return new DataView(buf.buffer, buf.byteOffset).getUint32(o, true);
}

function readFloat64(buf, o) {
  return new DataView(buf.buffer, buf.byteOffset).getFloat64(o, true);
}

function readInt64(buf, o) {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  const lo = dv.getUint32(o, true);
  const hi = dv.getInt32(o + 4, true);
  return BigInt(hi) * BigInt(0x100000000) + BigInt(lo >>> 0);
}

function readCString(buf, o) {
  let end = o;
  while (end < buf.length && buf[end] !== 0) end++;
  return { str: dec.decode(buf.slice(o, end)), next: end + 1 };
}

function deserializeDoc(buf, offset) {
  const size = readInt32(buf, offset);
  const end = offset + size - 1; // last byte is 0x00 terminator
  let o = offset + 4;
  const obj = {};
  let isArray = true;
  let arrayIdx = 0;

  while (o < end) {
    const type = buf[o++];
    if (type === 0) break;
    const { str: key, next } = readCString(buf, o);
    o = next;

    if (isArray && key !== String(arrayIdx)) isArray = false;
    arrayIdx++;

    let val;
    switch (type) {
      case 0x01: // double
        val = readFloat64(buf, o); o += 8;
        break;
      case 0x02: { // string
        const slen = readInt32(buf, o); o += 4;
        val = dec.decode(buf.slice(o, o + slen - 1)); o += slen;
        break;
      }
      case 0x03: { // embedded document
        const dsize = readInt32(buf, o);
        val = deserializeDoc(buf, o).doc; o += dsize;
        break;
      }
      case 0x05: { // binary
        const blen = readInt32(buf, o); o += 4;
        o++; // skip subtype byte
        val = buf.slice(o, o + blen); o += blen;
        break;
      }
      case 0x04: { // array
        const dsize = readInt32(buf, o);
        const inner = deserializeDoc(buf, o);
        val = inner.arr || Object.values(inner.doc);
        o += dsize;
        break;
      }
      case 0x07: { // objectId (12 bytes → hex string)
        val = Array.from(buf.slice(o, o + 12))
          .map(b => b.toString(16).padStart(2, "0")).join("");
        o += 12;
        break;
      }
      case 0x08: // boolean
        val = buf[o++] !== 0;
        break;
      case 0x09: { // UTC datetime (int64 ms)
        const ms = readInt64(buf, o); o += 8;
        val = new Date(Number(ms));
        break;
      }
      case 0x0a: // null
        val = null;
        break;
      case 0x10: // int32
        val = readInt32(buf, o); o += 4;
        break;
      case 0x12: // int64
        val = readInt64(buf, o); o += 8;
        break;
      default:
        // skip unknown types by reading doc size if possible
        val = null;
        break;
    }
    obj[key] = val;
  }

  // check if every key is a sequential numeric index → return as array
  const keys = Object.keys(obj);
  if (isArray && keys.length > 0) {
    return { doc: obj, arr: keys.map(k => obj[k]) };
  }
  return { doc: obj, arr: null };
}

export function bsonDeserialize(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return deserializeDoc(buf, 0).doc;
}

// ---- OP_MSG wire protocol ----

let _requestId = 1;

function buildOpMsg(body) {
  const bson = bsonSerialize(body);
  // header(16) + flags(4) + section kind(1) + bson
  const totalLen = 16 + 4 + 1 + bson.length;
  const msg = new Uint8Array(totalLen);
  const dv = new DataView(msg.buffer);
  dv.setInt32(0, totalLen, true);         // messageLength
  dv.setInt32(4, _requestId++, true);     // requestID
  dv.setInt32(8, 0, true);               // responseTo
  dv.setInt32(12, 2013, true);           // opCode = OP_MSG
  dv.setInt32(16, 0, true);             // flagBits
  msg[20] = 0x00;                        // section kind 0 (body)
  msg.set(bson, 21);
  return msg;
}

function parseOpMsg(buf) {
  // skip 16-byte header + 4-byte flags + 1-byte section kind = 21
  const bsonStart = 21;
  return bsonDeserialize(buf.slice(bsonStart));
}

// ---- SCRAM-SHA-256 helpers (Web Crypto API) ----

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function scramEscape(str) {
  return str.replace(/=/g, "=3D").replace(/,/g, "=2C");
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

async function pbkdf2SHA256(password, salt, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    keyMaterial, 256
  );
  return new Uint8Array(bits);
}

async function hmacSHA256(key, message) {
  const k = await crypto.subtle.importKey(
    "raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", k, message);
  return new Uint8Array(sig);
}

async function sha256(data) {
  const hash = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(hash);
}

// ---- MongoClient ----

export class MongoClient {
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
    if (this._buf.length < 4) return null;
    const msgLen = readInt32(this._buf, 0);
    if (this._buf.length < msgLen) return null;
    const msg = this._buf.slice(0, msgLen);
    this._buf = this._buf.slice(msgLen);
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

  async connect(port = 27017, host = "localhost", username, password, authDb = "admin") {
    try {
      await new Promise((resolve, reject) => {
        this._sock = new ProxySocket(this._proxyUrl);
        this._sock.on("data", (c) => { this._append(c); this._drain(); });
        this._sock.on("error", reject);
        this._sock.connect(port, host, () => resolve());
      });

      // send hello command
      const reply = await this.command("admin", { hello: 1 });
      if (!reply.ok && reply.ok !== 1) {
        throw new Error("MongoDB hello failed: " + JSON.stringify(reply));
      }

      if (username && password) {
        await this._authenticate(authDb, username, password);
      }
    } catch (err) {
      this.close();
      throw err;
    }

    return this;
  }

  async _authenticate(db, username, password) {
    // --- client-first ---
    const nonceBytes = crypto.getRandomValues(new Uint8Array(24));
    const clientNonce = bytesToBase64(nonceBytes);
    const bare = `n=${scramEscape(username)},r=${clientNonce}`;
    const clientFirstMsg = `n,,${bare}`;

    const startReply = await this.command(db, {
      saslStart: 1,
      mechanism: "SCRAM-SHA-256",
      payload: new BsonBinary(enc.encode(clientFirstMsg)),
      autoAuthorize: 1,
    });
    if (!startReply.ok) {
      throw new Error("saslStart failed: " + JSON.stringify(startReply));
    }

    // --- parse server-first ---
    const serverFirst = dec.decode(startReply.payload);
    const sfFields = {};
    for (const part of serverFirst.split(",")) {
      const idx = part.indexOf("=");
      sfFields[part.slice(0, idx)] = part.slice(idx + 1);
    }
    const combinedNonce = sfFields.r;
    const salt = base64ToBytes(sfFields.s);
    const iterations = parseInt(sfFields.i, 10);

    if (!combinedNonce.startsWith(clientNonce)) {
      throw new Error("SCRAM: server nonce doesn't start with client nonce");
    }

    // --- client-final ---
    const channelBinding = bytesToBase64(enc.encode("n,,"));
    const clientFinalNoProof = `c=${channelBinding},r=${combinedNonce}`;

    const saltedPassword = await pbkdf2SHA256(password, salt, iterations);
    const clientKey = await hmacSHA256(saltedPassword, enc.encode("Client Key"));
    const storedKey = await sha256(clientKey);
    const serverKey = await hmacSHA256(saltedPassword, enc.encode("Server Key"));

    const authMessage = `${bare},${serverFirst},${clientFinalNoProof}`;
    const clientSig = await hmacSHA256(storedKey, enc.encode(authMessage));
    const clientProof = xorBytes(clientKey, clientSig);

    const clientFinalMsg = `${clientFinalNoProof},p=${bytesToBase64(clientProof)}`;

    const contReply = await this.command(db, {
      saslContinue: 1,
      conversationId: startReply.conversationId,
      payload: new BsonBinary(enc.encode(clientFinalMsg)),
    });
    if (!contReply.ok) {
      throw new Error("saslContinue failed: " + JSON.stringify(contReply));
    }

    // --- verify server signature ---
    const serverFinal = dec.decode(contReply.payload);
    const svFields = {};
    for (const part of serverFinal.split(",")) {
      const idx = part.indexOf("=");
      svFields[part.slice(0, idx)] = part.slice(idx + 1);
    }
    const serverSig = await hmacSHA256(serverKey, enc.encode(authMessage));
    const expectedV = bytesToBase64(serverSig);
    if (svFields.v !== expectedV) {
      throw new Error("SCRAM: server signature mismatch");
    }

    // --- complete conversation if server hasn't set done ---
    if (!contReply.done) {
      const finalReply = await this.command(db, {
        saslContinue: 1,
        conversationId: contReply.conversationId,
        payload: new BsonBinary(new Uint8Array(0)),
      });
      if (!finalReply.ok) {
        throw new Error("saslContinue (final) failed: " + JSON.stringify(finalReply));
      }
    }
  }

  async command(db, cmd) {
    const body = { ...cmd, $db: db };
    this._sock.write(buildOpMsg(body));
    const raw = await this._read();
    return parseOpMsg(raw);
  }

  async insert(db, collection, docs) {
    return this.command(db, {
      insert: collection,
      documents: docs,
    });
  }

  async find(db, collection, filter = {}) {
    const reply = await this.command(db, {
      find: collection,
      filter,
    });
    return reply.cursor ? reply.cursor.firstBatch : [];
  }

  async delete(db, collection, filter = {}, limit = 0) {
    return this.command(db, {
      delete: collection,
      deletes: [{ q: filter, limit }],
    });
  }

  close() {
    if (this._sock) this._sock.end();
  }
}
