/**
 * Browser-compatible SSH2 client over ProxySocket.
 *
 * Implements ecdh-sha2-nistp256 key exchange, aes256-ctr / aes128-ctr ciphers,
 * hmac-sha2-256-etm / hmac-sha2-256 MACs, password and publickey auth,
 * exec and shell channels. Uses WebCrypto throughout.
 */
import { ProxySocket } from "../lib/proxy-socket.js";

// ---- Text codecs ----
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---- SSH message types ----
const MSG = {
  DISCONNECT: 1, IGNORE: 2, UNIMPLEMENTED: 3, DEBUG: 4,
  SERVICE_REQUEST: 5, SERVICE_ACCEPT: 6, EXT_INFO: 7,
  KEXINIT: 20, NEWKEYS: 21,
  KEXECDH_INIT: 30, KEXECDH_REPLY: 31,
  USERAUTH_REQUEST: 50, USERAUTH_FAILURE: 51,
  USERAUTH_SUCCESS: 52, USERAUTH_BANNER: 53,
  USERAUTH_PK_OK: 60,
  GLOBAL_REQUEST: 80, REQUEST_SUCCESS: 81, REQUEST_FAILURE: 82,
  CHANNEL_OPEN: 90, CHANNEL_OPEN_CONFIRMATION: 91,
  CHANNEL_OPEN_FAILURE: 92, CHANNEL_WINDOW_ADJUST: 93,
  CHANNEL_DATA: 94, CHANNEL_EXTENDED_DATA: 95,
  CHANNEL_EOF: 96, CHANNEL_CLOSE: 97,
  CHANNEL_REQUEST: 98, CHANNEL_SUCCESS: 99, CHANNEL_FAILURE: 100,
};

const CLIENT_VERSION = "SSH-2.0-proxy";
const INIT_WINDOW = 2097152;   // 2 MB
const MAX_PACKET = 32768;
const WINDOW_THRESHOLD = 1048576; // 1 MB

// ---- Utility helpers ----

function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

function readUint32(buf, off) {
  return new DataView(buf.buffer, buf.byteOffset).getUint32(off);
}

/** Encode a string or Uint8Array as SSH string (uint32 length + data). */
function sshString(data) {
  const b = typeof data === "string" ? enc.encode(data) : data;
  return concat(u32be(b.length), b);
}

/** Encode a Uint8Array as SSH mpint (big-endian, sign-extended). */
function sshMpint(buf) {
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i++;
  buf = buf.subarray(i);
  if (buf[0] & 0x80) {
    const padded = new Uint8Array(buf.length + 1);
    padded.set(buf, 1);
    buf = padded;
  }
  return sshString(buf);
}

/** Read an SSH string from buf at offset, return {data, next}. */
function readSSHString(buf, off) {
  if (off + 4 > buf.length) return null;
  const len = readUint32(buf, off);
  if (off + 4 + len > buf.length) return null;
  return { data: buf.subarray(off + 4, off + 4 + len), next: off + 4 + len };
}

/** Read SSH string as UTF-8 text. */
function readSSHStringText(buf, off) {
  const r = readSSHString(buf, off);
  return r ? { text: dec.decode(r.data), next: r.next } : null;
}

/** Encode a name-list for KEXINIT. */
function nameList(arr) { return sshString(arr.join(",")); }

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64UrlEncode(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---- Crypto helpers ----

async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

async function hmacSha256Import(key) {
  return crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function hmacSha256Sign(key, data) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}

async function hmacSha256Verify(key, sig, data) {
  return crypto.subtle.verify("HMAC", key, sig, data);
}

/** Increment a 16-byte big-endian AES-CTR counter by n blocks. */
function incrementCounter(ctr, n) {
  for (let b = 0; b < n; b++) {
    for (let i = 15; i >= 0; i--) {
      if (++ctr[i] !== 0) break;
    }
  }
}

/** AES-CTR encrypt/decrypt a chunk, then advance the counter. */
async function aesCtr(key, counter, data) {
  const result = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-CTR", counter, length: 128 }, key, data
  ));
  incrementCounter(counter, Math.ceil(data.length / 16));
  return result;
}

// ---- Key parsing ----

/** BigInt from big-endian Uint8Array */
function bytesToBigInt(buf) {
  let r = 0n;
  for (let i = 0; i < buf.length; i++) r = (r << 8n) | BigInt(buf[i]);
  return r;
}

/** BigInt to big-endian Uint8Array, minimum `minLen` bytes. */
function bigIntToBytes(n, minLen = 0) {
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  if (bytes.length >= minLen) return bytes;
  const padded = new Uint8Array(minLen);
  padded.set(bytes, minLen - bytes.length);
  return padded;
}

/**
 * Parse an OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----).
 * Supports unencrypted RSA and ECDSA P-256 keys.
 */
async function parseOpenSSHKey(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const raw = base64ToBytes(b64);

  // Verify magic "openssh-key-v1\0"
  const magic = "openssh-key-v1\0";
  for (let i = 0; i < magic.length; i++) {
    if (raw[i] !== magic.charCodeAt(i)) throw new Error("Not an OpenSSH key");
  }

  let off = magic.length;
  const ciphername = readSSHStringText(raw, off); off = ciphername.next;
  const kdfname = readSSHStringText(raw, off); off = kdfname.next;
  const kdfopts = readSSHString(raw, off); off = kdfopts.next;
  off += 4; // numKeys

  if (ciphername.text !== "none" || kdfname.text !== "none") {
    throw new Error("Encrypted OpenSSH keys not supported. Convert with: ssh-keygen -p -m pem");
  }

  // Skip public key section
  const pubKey = readSSHString(raw, off); off = pubKey.next;

  // Private key section
  const privBlob = readSSHString(raw, off);
  const priv = privBlob.data;

  // Check padding: first 4 bytes repeated twice must match
  const check1 = readUint32(priv, 0);
  const check2 = readUint32(priv, 4);
  if (check1 !== check2) throw new Error("OpenSSH key checkint mismatch");

  let p = 8;
  const keyType = readSSHStringText(priv, p); p = keyType.next;

  if (keyType.text === "ssh-rsa") {
    const n = readSSHString(priv, p); p = n.next;
    const e = readSSHString(priv, p); p = e.next;
    const d = readSSHString(priv, p); p = d.next;
    const iqmp = readSSHString(priv, p); p = iqmp.next;
    const pVal = readSSHString(priv, p); p = pVal.next;
    const qVal = readSSHString(priv, p); p = qVal.next;

    // Compute dp, dq from d, p, q using BigInt
    const dBig = bytesToBigInt(d.data);
    const pBig = bytesToBigInt(pVal.data);
    const qBig = bytesToBigInt(qVal.data);
    const dp = dBig % (pBig - 1n);
    const dq = dBig % (qBig - 1n);
    const qi = bytesToBigInt(iqmp.data);

    // Strip leading zero from mpint-encoded values for JWK
    const strip = (buf) => { let i = 0; while (i < buf.length - 1 && buf[i] === 0) i++; return buf.subarray(i); };

    const nBytes = strip(n.data);
    const eBytes = strip(e.data);
    const byteLen = nBytes.length;

    const jwk = {
      kty: "RSA", key_ops: ["sign"],
      n: base64UrlEncode(nBytes),
      e: base64UrlEncode(eBytes),
      d: base64UrlEncode(bigIntToBytes(dBig, byteLen)),
      p: base64UrlEncode(bigIntToBytes(pBig, Math.ceil(byteLen / 2))),
      q: base64UrlEncode(bigIntToBytes(qBig, Math.ceil(byteLen / 2))),
      dp: base64UrlEncode(bigIntToBytes(dp, Math.ceil(byteLen / 2))),
      dq: base64UrlEncode(bigIntToBytes(dq, Math.ceil(byteLen / 2))),
      qi: base64UrlEncode(bigIntToBytes(qi, Math.ceil(byteLen / 2))),
    };

    const signingKey = await crypto.subtle.importKey(
      "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
    );

    // Build SSH public key blob: string "ssh-rsa" + string e + string n
    const publicKeyBlob = concat(sshString("ssh-rsa"), sshString(e.data), sshString(n.data));
    return { algorithm: "rsa-sha2-256", signingKey, publicKeyBlob };
  }

  if (keyType.text.startsWith("ecdsa-sha2-nistp256")) {
    const curveName = readSSHStringText(priv, p); p = curveName.next;
    const Q = readSSHString(priv, p); p = Q.next;
    const dVal = readSSHString(priv, p); p = dVal.next;

    // Q is uncompressed point: 0x04 || x(32) || y(32)
    if (Q.data[0] !== 0x04 || Q.data.length !== 65) {
      throw new Error("Expected uncompressed P-256 point");
    }
    const x = Q.data.subarray(1, 33);
    const y = Q.data.subarray(33, 65);
    // Strip leading zeros from d
    let dBytes = dVal.data;
    let di = 0;
    while (di < dBytes.length - 1 && dBytes[di] === 0) di++;
    dBytes = dBytes.subarray(di);
    // Pad d to 32 bytes
    if (dBytes.length < 32) {
      const padded = new Uint8Array(32);
      padded.set(dBytes, 32 - dBytes.length);
      dBytes = padded;
    }

    const jwk = {
      kty: "EC", crv: "P-256", key_ops: ["sign"],
      x: base64UrlEncode(x),
      y: base64UrlEncode(y),
      d: base64UrlEncode(dBytes),
    };

    const signingKey = await crypto.subtle.importKey(
      "jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]
    );

    const publicKeyBlob = concat(
      sshString("ecdsa-sha2-nistp256"),
      sshString("nistp256"),
      sshString(Q.data)
    );
    return { algorithm: "ecdsa-sha2-nistp256", signingKey, publicKeyBlob };
  }

  throw new Error(`Unsupported OpenSSH key type: ${keyType.text}`);
}

/**
 * Parse a PKCS#8 PEM key (-----BEGIN PRIVATE KEY-----).
 * Uses WebCrypto importKey("pkcs8") for RSA and ECDSA.
 */
async function parsePKCS8Key(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const der = base64ToBytes(b64);

  // Try ECDSA P-256 first
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]
    );
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const x = base64ToBytes(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "==");
    const y = base64ToBytes(jwk.y.replace(/-/g, "+").replace(/_/g, "/") + "==");
    const Q = concat(new Uint8Array([0x04]), x, y);
    const publicKeyBlob = concat(
      sshString("ecdsa-sha2-nistp256"),
      sshString("nistp256"),
      sshString(Q)
    );
    return { algorithm: "ecdsa-sha2-nistp256", signingKey: key, publicKeyBlob };
  } catch { /* not ECDSA */ }

  // Try RSA
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["sign"]
    );
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const n = base64ToBytes(jwk.n.replace(/-/g, "+").replace(/_/g, "/") + "==");
    const e = base64ToBytes(jwk.e.replace(/-/g, "+").replace(/_/g, "/") + "==");
    const publicKeyBlob = concat(sshString("ssh-rsa"), sshString(e), sshString(n));
    return { algorithm: "rsa-sha2-256", signingKey: key, publicKeyBlob };
  } catch { /* not RSA */ }

  throw new Error("Unsupported PKCS#8 key type");
}

/** Parse a PEM private key (dispatches to OpenSSH or PKCS#8). */
async function parsePrivateKey(pem) {
  if (pem.includes("BEGIN OPENSSH PRIVATE KEY")) return parseOpenSSHKey(pem);
  if (pem.includes("BEGIN PRIVATE KEY")) return parsePKCS8Key(pem);
  throw new Error("Unsupported key format. Use OpenSSH or PKCS#8 PEM.");
}

// ---- KEXINIT ----

const KEX_ALGOS = ["ecdh-sha2-nistp256"];
const HOST_KEY_ALGOS = ["rsa-sha2-256", "ecdsa-sha2-nistp256"];
const CIPHERS = ["aes256-ctr", "aes128-ctr"];
const MACS = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"];
const COMPRESS = ["none"];
const STRICT_KEX_C = "kex-strict-c-v00@openssh.com";
const STRICT_KEX_S = "kex-strict-s-v00@openssh.com";

function buildKexInit() {
  const cookie = crypto.getRandomValues(new Uint8Array(16));
  const kexList = [...KEX_ALGOS, STRICT_KEX_C];
  return concat(
    new Uint8Array([MSG.KEXINIT]),
    cookie,
    nameList(kexList),           // kex_algorithms
    nameList(HOST_KEY_ALGOS),    // server_host_key_algorithms
    nameList(CIPHERS),           // encryption c->s
    nameList(CIPHERS),           // encryption s->c
    nameList(MACS),              // mac c->s
    nameList(MACS),              // mac s->c
    nameList(COMPRESS),          // compression c->s
    nameList(COMPRESS),          // compression s->c
    nameList([]),                // languages c->s
    nameList([]),                // languages s->c
    new Uint8Array([0]),         // first_kex_packet_follows = false
    u32be(0),                    // reserved
  );
}

function parseKexInit(payload) {
  let off = 17; // skip msg type + 16-byte cookie
  const lists = [];
  for (let i = 0; i < 10; i++) {
    const r = readSSHString(payload, off);
    if (!r) throw new Error("Truncated KEXINIT");
    lists.push(dec.decode(r.data).split(",").filter(Boolean));
    off = r.next;
  }
  return {
    kex: lists[0], hostKey: lists[1],
    cipherCS: lists[2], cipherSC: lists[3],
    macCS: lists[4], macSC: lists[5],
    compressCS: lists[6], compressSC: lists[7],
  };
}

function negotiate(client, server) {
  for (const c of client) {
    if (server.includes(c)) return c;
  }
  return null;
}

// ---- ECDH key exchange ----

async function generateECDH() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { publicKey: pub, privateKey: pair.privateKey };
}

async function computeSharedSecret(privateKey, serverPub) {
  const serverKey = await crypto.subtle.importKey(
    "raw", serverPub, { name: "ECDH", namedCurve: "P-256" }, false, []
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: serverKey }, privateKey, 256
  );
  return new Uint8Array(bits);
}

/** Compute exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || e || f || K). */
async function computeExchangeHash(vc, vs, ic, is_, ks, e, f, k) {
  const data = concat(
    sshString(vc), sshString(vs),
    sshString(ic), sshString(is_),
    sshString(ks),
    sshString(e), sshString(f),
    sshMpint(k),
  );
  return sha256(data);
}

/** Verify the server host key signature over the exchange hash. */
async function verifyHostKey(hostKeyBlob, sig, exchangeHash) {
  const keyTypeR = readSSHStringText(hostKeyBlob, 0);
  if (!keyTypeR) throw new Error("Malformed host key");
  const keyType = keyTypeR.text;

  // Parse signature blob: string algo + string sigdata
  const sigAlgoR = readSSHStringText(sig, 0);
  const sigDataR = readSSHString(sig, sigAlgoR.next);
  const sigAlgo = sigAlgoR.text;
  let sigData = sigDataR.data;

  if (sigAlgo === "rsa-sha2-256" && (keyType === "ssh-rsa" || keyType === "rsa-sha2-256")) {
    // Parse RSA public key: string "ssh-rsa" + string e + string n
    let off = keyTypeR.next;
    const eR = readSSHString(hostKeyBlob, off); off = eR.next;
    const nR = readSSHString(hostKeyBlob, off);

    // Strip leading zeros for JWK
    const strip = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; return b.subarray(i); };
    const jwk = {
      kty: "RSA",
      n: base64UrlEncode(strip(nR.data)),
      e: base64UrlEncode(strip(eR.data)),
    };
    const key = await crypto.subtle.importKey(
      "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
    );
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigData, exchangeHash);
  }

  if (sigAlgo === "ecdsa-sha2-nistp256") {
    // Parse ECDSA public key: string type + string curvename + string Q
    let off = keyTypeR.next;
    const curveR = readSSHString(hostKeyBlob, off); off = curveR.next;
    const QR = readSSHString(hostKeyBlob, off);
    const Q = QR.data;
    if (Q[0] !== 0x04 || Q.length !== 65) throw new Error("Invalid ECDSA public key");

    const jwk = {
      kty: "EC", crv: "P-256",
      x: base64UrlEncode(Q.subarray(1, 33)),
      y: base64UrlEncode(Q.subarray(33, 65)),
    };
    const key = await crypto.subtle.importKey(
      "jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
    );

    // Convert SSH ECDSA sig {mpint r, mpint s} to raw r||s (32+32 bytes)
    const rR = readSSHString(sigData, 0);
    const sR = readSSHString(sigData, rR.next);
    const pad32 = (b) => {
      // Strip leading zero byte(s) from mpint
      let i = 0;
      while (i < b.length - 1 && b[i] === 0) i++;
      b = b.subarray(i);
      if (b.length >= 32) return b.subarray(b.length - 32);
      const p = new Uint8Array(32);
      p.set(b, 32 - b.length);
      return p;
    };
    const rawSig = concat(pad32(rR.data), pad32(sR.data));
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, rawSig, exchangeHash
    );
  }

  throw new Error(`Unsupported host key algorithm: ${sigAlgo}`);
}

/** Derive a key of `len` bytes: HASH(K || H || char || session_id), extended if needed. */
async function deriveKey(k, h, sessionId, char, len) {
  const kEncoded = sshMpint(k);
  const charBuf = enc.encode(char);

  let digest = await sha256(concat(kEncoded, h, charBuf, sessionId));
  while (digest.length < len) {
    const extra = await sha256(concat(kEncoded, h, digest));
    digest = concat(digest, extra);
  }
  return digest.subarray(0, len);
}

/** Derive all 6 keys (A-F) after key exchange. */
async function deriveKeys(K, H, sessionId, csCipher, scCipher) {
  const cipherKeyLen = { "aes256-ctr": 32, "aes128-ctr": 16 };
  const csKeyLen = cipherKeyLen[csCipher] || 32;
  const scKeyLen = cipherKeyLen[scCipher] || 32;

  const [csIV, scIV, csKey, scKey, csMacKey, scMacKey] = await Promise.all([
    deriveKey(K, H, sessionId, "A", 16),  // client->server IV
    deriveKey(K, H, sessionId, "B", 16),  // server->client IV
    deriveKey(K, H, sessionId, "C", csKeyLen),  // client->server cipher key
    deriveKey(K, H, sessionId, "D", scKeyLen),  // server->client cipher key
    deriveKey(K, H, sessionId, "E", 32),  // client->server MAC key
    deriveKey(K, H, sessionId, "F", 32),  // server->client MAC key
  ]);

  return { csIV, scIV, csKey, scKey, csMacKey, scMacKey };
}

// ---- SSH Packet layer ----

const BLOCK_SIZE = 16; // AES block size

// ---- SSHClient class ----

export class SSHClient {
  constructor(proxyUrl) {
    this._proxyUrl = proxyUrl;
    this._sock = null;
    this._buf = new Uint8Array(0);
    this._waiters = [];

    // Encryption state
    this._encrypted = false;
    this._etm = false;
    this._sendSeq = 0;
    this._recvSeq = 0;
    this._sendCipherKey = null;
    this._recvCipherKey = null;
    this._sendCounter = null;
    this._recvCounter = null;
    this._sendMacKey = null;
    this._recvMacKey = null;

    // KEX state
    this._sessionId = null;
    this._strictKex = false;

    // Channel state
    this._channels = {};
    this._nextChanId = 0;
  }

  // ---- Buffer management ----

  _append(chunk) {
    const u8 = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    const next = new Uint8Array(this._buf.length + u8.length);
    next.set(this._buf);
    next.set(u8, this._buf.length);
    this._buf = next;
  }

  _consume(n) {
    const data = this._buf.subarray(0, n);
    this._buf = this._buf.slice(n);
    return data;
  }

  /** Wait for at least n raw bytes in the buffer. */
  _waitForBytes(n) {
    if (this._buf.length >= n) return Promise.resolve();
    return new Promise((resolve) => {
      const check = () => {
        if (this._buf.length >= n) { resolve(); return; }
        this._waiters.push(check);
      };
      this._waiters.push(check);
    });
  }

  _drain() {
    const waiters = this._waiters.splice(0);
    for (const w of waiters) w();
  }

  // ---- Raw line reading (for version exchange) ----

  async _readLine() {
    while (true) {
      for (let i = 0; i < this._buf.length - 1; i++) {
        if (this._buf[i] === 0x0d && this._buf[i + 1] === 0x0a) {
          const line = dec.decode(this._buf.subarray(0, i));
          this._buf = this._buf.slice(i + 2);
          return line;
        }
      }
      await new Promise((r) => this._waiters.push(r));
    }
  }

  // ---- Packet send (plaintext or encrypted) ----

  async _sendPacket(payload) {
    if (!this._encrypted) {
      // Plaintext: packet_length(4) + padding_length(1) + payload + padding
      const blockSize = 8; // minimum block size for plaintext
      const padMin = 4;
      const totalMin = 5 + payload.length;
      let padLen = blockSize - (totalMin % blockSize);
      if (padLen < padMin) padLen += blockSize;
      const packetLen = 1 + payload.length + padLen;
      const packet = new Uint8Array(4 + packetLen);
      new DataView(packet.buffer).setUint32(0, packetLen);
      packet[4] = padLen;
      packet.set(payload, 5);
      crypto.getRandomValues(packet.subarray(5 + payload.length));
      this._sock.write(packet);
      this._sendSeq = (this._sendSeq + 1) >>> 0;
      return;
    }

    // Encrypted packet
    // In ETM mode, only the body (pad_len + payload + padding) is encrypted,
    // so alignment is based on (1 + payload.length). In standard mode, the
    // entire packet including 4-byte length is encrypted.
    const padMin = 4;
    const aadLen = this._etm ? 4 : 0;
    const unpadded = 4 + 1 + payload.length;
    let padLen = BLOCK_SIZE - ((unpadded - aadLen) & (BLOCK_SIZE - 1));
    if (padLen < padMin) padLen += BLOCK_SIZE;
    const packetLen = 1 + payload.length + padLen;

    // Build unencrypted body: padding_length(1) + payload + random_padding
    const body = new Uint8Array(1 + payload.length + padLen);
    body[0] = padLen;
    body.set(payload, 1);
    crypto.getRandomValues(body.subarray(1 + payload.length));

    const lenBytes = u32be(packetLen);

    if (this._etm) {
      // ETM: encrypt body, MAC over seqno + cleartext_len + ciphertext
      const encBody = await aesCtr(this._sendCipherKey, this._sendCounter, body);
      const macData = concat(u32be(this._sendSeq), lenBytes, encBody);
      const mac = await hmacSha256Sign(this._sendMacKey, macData);
      const wire = concat(lenBytes, encBody, mac);
      this._sock.write(wire);
    } else {
      // Standard: MAC over seqno + unencrypted_packet, then encrypt entire packet
      const unencrypted = concat(lenBytes, body);
      const macData = concat(u32be(this._sendSeq), unencrypted);
      const mac = await hmacSha256Sign(this._sendMacKey, macData);
      const encrypted = await aesCtr(this._sendCipherKey, this._sendCounter, unencrypted);
      this._sock.write(concat(encrypted, mac));
    }

    this._sendSeq = (this._sendSeq + 1) >>> 0;
  }

  /** Read one SSH packet payload. Handles transport messages internally. */
  async _readPacket() {
    while (true) {
      const payload = await this._readPacketRaw();
      const type = payload[0];

      // Handle transport messages internally
      if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.EXT_INFO) continue;
      if (type === MSG.UNIMPLEMENTED) continue;
      if (type === MSG.DISCONNECT) {
        const reason = readUint32(payload, 1);
        const descR = readSSHStringText(payload, 5);
        const desc = descR ? descR.text : "";
        throw new Error(`SSH disconnect: reason=${reason} ${desc}`);
      }

      // Handle channel window adjustments inline
      if (type === MSG.CHANNEL_WINDOW_ADJUST) {
        const recipChan = readUint32(payload, 1);
        const bytesToAdd = readUint32(payload, 5);
        const ch = this._channels[recipChan];
        if (ch) ch.remoteWindow += bytesToAdd;
        continue;
      }

      // Dispatch channel data/events to channel waiters
      if (type >= MSG.CHANNEL_DATA && type <= MSG.CHANNEL_CLOSE) {
        const recipChan = readUint32(payload, 1);
        const ch = this._channels[recipChan];
        if (ch) {
          this._handleChannelMsg(ch, type, payload);
          continue;
        }
      }
      if (type === MSG.CHANNEL_REQUEST) {
        const recipChan = readUint32(payload, 1);
        const ch = this._channels[recipChan];
        if (ch) {
          this._handleChannelMsg(ch, type, payload);
          continue;
        }
      }

      // Handle global requests
      if (type === MSG.GLOBAL_REQUEST) {
        // Reply false
        const reqR = readSSHString(payload, 1);
        if (reqR && payload[reqR.next]) {
          await this._sendPacket(new Uint8Array([MSG.REQUEST_FAILURE]));
        }
        continue;
      }

      return payload;
    }
  }

  /** Read a single raw packet (decrypting if needed). */
  async _readPacketRaw() {
    if (!this._encrypted) {
      // Plaintext: read 4-byte length, then rest
      await this._waitForBytes(4);
      const lenBytes = this._buf.subarray(0, 4);
      const packetLen = readUint32(lenBytes, 0);
      await this._waitForBytes(4 + packetLen);
      const raw = this._consume(4 + packetLen);
      const padLen = raw[4];
      const payloadLen = packetLen - 1 - padLen;
      this._recvSeq = (this._recvSeq + 1) >>> 0;
      return raw.subarray(5, 5 + payloadLen);
    }

    const macLen = 32; // hmac-sha2-256

    if (this._etm) {
      // ETM: 4 cleartext bytes (packet_length), then encrypted body, then MAC
      await this._waitForBytes(4);
      const lenBytes = this._buf.subarray(0, 4).slice();
      const packetLen = readUint32(lenBytes, 0);
      const totalNeeded = 4 + packetLen + macLen;
      await this._waitForBytes(totalNeeded);
      const raw = this._consume(totalNeeded);

      const encBody = raw.subarray(4, 4 + packetLen);
      const mac = raw.subarray(4 + packetLen, 4 + packetLen + macLen);

      // Verify MAC: seqno + cleartext_len + encrypted_body
      const macData = concat(u32be(this._recvSeq), lenBytes, encBody);
      const valid = await hmacSha256Verify(this._recvMacKey, mac, macData);
      if (!valid) throw new Error("MAC verification failed");

      // Decrypt body
      const body = await aesCtr(this._recvCipherKey, this._recvCounter, encBody);
      const padLen = body[0];
      const payloadLen = packetLen - 1 - padLen;
      this._recvSeq = (this._recvSeq + 1) >>> 0;
      return body.subarray(1, 1 + payloadLen);
    } else {
      // Standard: decrypt first block to get length, then read rest
      await this._waitForBytes(BLOCK_SIZE);

      // Decrypt first block to peek at length
      const firstBlockEnc = this._buf.subarray(0, BLOCK_SIZE).slice();
      const peekCounter = this._recvCounter.slice();
      const firstBlock = await aesCtr(this._recvCipherKey, peekCounter, firstBlockEnc);
      const packetLen = readUint32(firstBlock, 0);

      const totalEncLen = 4 + packetLen;
      // Round up to block boundary
      const encLen = Math.ceil(totalEncLen / BLOCK_SIZE) * BLOCK_SIZE;
      const totalNeeded = encLen + macLen;
      await this._waitForBytes(totalNeeded);
      const raw = this._consume(totalNeeded);

      // Decrypt remaining blocks (first block already decrypted)
      this._recvCounter = peekCounter;
      const remainEnc = raw.subarray(BLOCK_SIZE, encLen);
      const remainDec = remainEnc.length > 0
        ? await aesCtr(this._recvCipherKey, this._recvCounter, remainEnc)
        : new Uint8Array(0);
      const decrypted = concat(firstBlock, remainDec);
      const mac = raw.subarray(encLen, encLen + macLen);

      // Verify MAC over seqno + decrypted packet (length + body)
      const macData = concat(u32be(this._recvSeq), decrypted.subarray(0, totalEncLen));
      const valid = await hmacSha256Verify(this._recvMacKey, mac, macData);
      if (!valid) throw new Error("MAC verification failed");

      const padLen = decrypted[4];
      const payloadLen = packetLen - 1 - padLen;
      this._recvSeq = (this._recvSeq + 1) >>> 0;
      return decrypted.subarray(5, 5 + payloadLen);
    }
  }

  // ---- Authentication ----

  async _authPassword(username, password) {
    const payload = concat(
      new Uint8Array([MSG.USERAUTH_REQUEST]),
      sshString(username),
      sshString("ssh-connection"),
      sshString("password"),
      new Uint8Array([0]), // FALSE
      sshString(password),
    );
    await this._sendPacket(payload);
    const reply = await this._readPacket();
    if (reply[0] === MSG.USERAUTH_SUCCESS) return true;
    if (reply[0] === MSG.USERAUTH_FAILURE) return false;
    if (reply[0] === MSG.USERAUTH_BANNER) {
      // Read banner, then expect next reply
      const next = await this._readPacket();
      return next[0] === MSG.USERAUTH_SUCCESS;
    }
    throw new Error(`Unexpected auth reply: ${reply[0]}`);
  }

  async _authPublicKey(username, privateKeyPem) {
    const { algorithm, signingKey, publicKeyBlob } = await parsePrivateKey(privateKeyPem);

    // Step 1: PK_OK probe
    const probe = concat(
      new Uint8Array([MSG.USERAUTH_REQUEST]),
      sshString(username),
      sshString("ssh-connection"),
      sshString("publickey"),
      new Uint8Array([0]), // FALSE = probe only
      sshString(algorithm),
      sshString(publicKeyBlob),
    );
    await this._sendPacket(probe);
    const probeReply = await this._readPacket();

    if (probeReply[0] === MSG.USERAUTH_FAILURE) return false;
    if (probeReply[0] === MSG.USERAUTH_BANNER) {
      const next = await this._readPacket();
      if (next[0] === MSG.USERAUTH_FAILURE) return false;
    }
    // MSG 60 = USERAUTH_PK_OK for publickey

    // Step 2: signed request
    // Build the data to sign: session_id + unsigned packet (without the signature)
    const unsigned = concat(
      new Uint8Array([MSG.USERAUTH_REQUEST]),
      sshString(username),
      sshString("ssh-connection"),
      sshString("publickey"),
      new Uint8Array([1]), // TRUE = signed
      sshString(algorithm),
      sshString(publicKeyBlob),
    );
    const signData = concat(sshString(this._sessionId), unsigned);

    let rawSig;
    if (algorithm === "rsa-sha2-256") {
      rawSig = new Uint8Array(await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5", signingKey, signData
      ));
    } else if (algorithm === "ecdsa-sha2-nistp256") {
      const ecSig = new Uint8Array(await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" }, signingKey, signData
      ));
      // Convert raw r||s (64 bytes) to SSH mpint format
      const r = ecSig.subarray(0, 32);
      const s = ecSig.subarray(32, 64);
      rawSig = concat(sshMpint(r), sshMpint(s));
    } else {
      throw new Error(`Unsupported signing algorithm: ${algorithm}`);
    }

    // Wrap signature as SSH signature blob: string algo + string sigdata
    const sigBlob = concat(sshString(algorithm), sshString(rawSig));

    const signedPacket = concat(unsigned, sshString(sigBlob));
    await this._sendPacket(signedPacket);

    const reply = await this._readPacket();
    if (reply[0] === MSG.USERAUTH_BANNER) {
      const next = await this._readPacket();
      return next[0] === MSG.USERAUTH_SUCCESS;
    }
    return reply[0] === MSG.USERAUTH_SUCCESS;
  }

  async _authenticate(username, opts) {
    // Request ssh-userauth service
    await this._sendPacket(concat(
      new Uint8Array([MSG.SERVICE_REQUEST]),
      sshString("ssh-userauth"),
    ));
    const svcReply = await this._readPacket();
    if (svcReply[0] !== MSG.SERVICE_ACCEPT) {
      throw new Error(`Service request rejected: ${svcReply[0]}`);
    }

    // Try publickey first if key is provided
    if (opts.privateKey) {
      const ok = await this._authPublicKey(username, opts.privateKey);
      if (ok) return;
    }

    // Try password
    if (opts.password != null) {
      const ok = await this._authPassword(username, opts.password);
      if (ok) return;
      throw new Error("Password authentication failed");
    }

    throw new Error("No authentication methods succeeded");
  }

  // ---- Channel management ----

  async _openChannel(type = "session") {
    const localId = this._nextChanId++;
    const ch = {
      localId,
      remoteId: -1,
      remoteWindow: 0,
      remoteMaxPacket: 0,
      localWindow: INIT_WINDOW,
      dataQueue: [],
      dataWaiters: [],
      extQueue: [],
      extWaiters: [],
      exitCode: null,
      eof: false,
      closed: false,
      closeWaiters: [],
    };
    this._channels[localId] = ch;

    const payload = concat(
      new Uint8Array([MSG.CHANNEL_OPEN]),
      sshString(type),
      u32be(localId),
      u32be(INIT_WINDOW),
      u32be(MAX_PACKET),
    );
    await this._sendPacket(payload);

    // Wait for CHANNEL_OPEN_CONFIRMATION
    const reply = await this._readPacketQueued();
    if (reply[0] === MSG.CHANNEL_OPEN_FAILURE) {
      const reason = readUint32(reply, 1);
      const descR = readSSHStringText(reply, 5);
      delete this._channels[localId];
      throw new Error(`Channel open failed: reason=${reason} ${descR ? descR.text : ""}`);
    }
    if (reply[0] !== MSG.CHANNEL_OPEN_CONFIRMATION) {
      throw new Error(`Unexpected reply to CHANNEL_OPEN: ${reply[0]}`);
    }

    // reply: [type(1)] [recipient_channel(4)] [sender_channel(4)] [window(4)] [maxpacket(4)]
    // recipient_channel = our localId echoed back, sender_channel = server's channel ID
    ch.remoteId = readUint32(reply, 5);
    ch.remoteWindow = readUint32(reply, 9);
    ch.remoteMaxPacket = readUint32(reply, 13);

    return ch;
  }

  _handleChannelMsg(ch, type, payload) {
    if (type === MSG.CHANNEL_DATA) {
      const dataR = readSSHString(payload, 5);
      if (!dataR) return;
      ch.localWindow -= dataR.data.length;
      if (ch.localWindow < WINDOW_THRESHOLD) {
        const adjust = INIT_WINDOW - ch.localWindow;
        ch.localWindow += adjust;
        this._sendPacket(concat(
          new Uint8Array([MSG.CHANNEL_WINDOW_ADJUST]),
          u32be(ch.remoteId),
          u32be(adjust),
        ));
      }
      if (ch.dataWaiters.length) {
        ch.dataWaiters.shift()(dataR.data);
      } else {
        ch.dataQueue.push(dataR.data);
      }
    } else if (type === MSG.CHANNEL_EXTENDED_DATA) {
      // dataType at offset 5 (skip), data at offset 9
      const dataR = readSSHString(payload, 9);
      if (!dataR) return;
      ch.localWindow -= dataR.data.length;
      if (ch.localWindow < WINDOW_THRESHOLD) {
        const adjust = INIT_WINDOW - ch.localWindow;
        ch.localWindow += adjust;
        this._sendPacket(concat(
          new Uint8Array([MSG.CHANNEL_WINDOW_ADJUST]),
          u32be(ch.remoteId),
          u32be(adjust),
        ));
      }
      if (ch.extWaiters.length) {
        ch.extWaiters.shift()(dataR.data);
      } else {
        ch.extQueue.push(dataR.data);
      }
    } else if (type === MSG.CHANNEL_EOF) {
      ch.eof = true;
      // Resolve any pending data/ext waiters with null
      for (const w of ch.dataWaiters.splice(0)) w(null);
      for (const w of ch.extWaiters.splice(0)) w(null);
    } else if (type === MSG.CHANNEL_CLOSE) {
      ch.closed = true;
      ch.eof = true;
      for (const w of ch.dataWaiters.splice(0)) w(null);
      for (const w of ch.extWaiters.splice(0)) w(null);
      for (const w of ch.closeWaiters.splice(0)) w();
    } else if (type === MSG.CHANNEL_REQUEST) {
      const reqTypeR = readSSHString(payload, 5);
      if (!reqTypeR) return;
      const reqType = dec.decode(reqTypeR.data);
      if (reqType === "exit-status") {
        ch.exitCode = readUint32(payload, reqTypeR.next + 1); // skip want_reply byte
      }
    }
  }

  async _channelRead(ch) {
    if (ch.dataQueue.length) return ch.dataQueue.shift();
    if (ch.eof || ch.closed) return null;
    return new Promise((r) => ch.dataWaiters.push(r));
  }

  async _channelReadExt(ch) {
    if (ch.extQueue.length) return ch.extQueue.shift();
    if (ch.eof || ch.closed) return null;
    return new Promise((r) => ch.extWaiters.push(r));
  }

  async _channelWrite(ch, data) {
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    let offset = 0;
    while (offset < bytes.length) {
      // Wait for remote window space
      while (ch.remoteWindow <= 0 && !ch.closed) {
        await new Promise((r) => setTimeout(r, 10));
      }
      if (ch.closed) throw new Error("Channel closed");
      const chunkSize = Math.min(bytes.length - offset, ch.remoteWindow, ch.remoteMaxPacket);
      const chunk = bytes.subarray(offset, offset + chunkSize);
      await this._sendPacket(concat(
        new Uint8Array([MSG.CHANNEL_DATA]),
        u32be(ch.remoteId),
        sshString(chunk),
      ));
      ch.remoteWindow -= chunkSize;
      offset += chunkSize;
    }
  }

  async _channelClose(ch) {
    if (!ch.closed) {
      await this._sendPacket(concat(
        new Uint8Array([MSG.CHANNEL_CLOSE]),
        u32be(ch.remoteId),
      ));
      if (!ch.closed) {
        await new Promise((r) => ch.closeWaiters.push(r));
      }
    }
    delete this._channels[ch.localId];
  }

  // ---- Background packet reader ----

  _startPacketReader() {
    this._readerRunning = true;
    this._packetQueue = [];
    this._packetWaiters = [];

    const readLoop = async () => {
      try {
        while (this._readerRunning) {
          const payload = await this._readPacketRaw();
          const type = payload[0];

          // Handle transport messages
          if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.EXT_INFO || type === MSG.UNIMPLEMENTED) continue;
          if (type === MSG.DISCONNECT) {
            const reason = readUint32(payload, 1);
            const descR = readSSHStringText(payload, 5);
            const err = new Error(`SSH disconnect: reason=${reason} ${descR ? descR.text : ""}`);
            this._readerRunning = false;
            for (const w of this._packetWaiters.splice(0)) w({ error: err });
            // Also fail all channel waiters
            for (const ch of Object.values(this._channels)) {
              ch.closed = true;
              ch.eof = true;
              for (const w of ch.dataWaiters.splice(0)) w(null);
              for (const w of ch.extWaiters.splice(0)) w(null);
              for (const w of ch.closeWaiters.splice(0)) w();
            }
            return;
          }

          // Handle channel window adjustments inline
          if (type === MSG.CHANNEL_WINDOW_ADJUST) {
            const recipChan = readUint32(payload, 1);
            const bytesToAdd = readUint32(payload, 5);
            const ch = this._channels[recipChan];
            if (ch) ch.remoteWindow += bytesToAdd;
            continue;
          }

          // Dispatch channel messages
          if ((type >= MSG.CHANNEL_DATA && type <= MSG.CHANNEL_CLOSE) || type === MSG.CHANNEL_REQUEST) {
            const recipChan = readUint32(payload, 1);
            const ch = this._channels[recipChan];
            if (ch) {
              this._handleChannelMsg(ch, type, payload);
              continue;
            }
          }

          // Handle global requests
          if (type === MSG.GLOBAL_REQUEST) {
            const reqR = readSSHString(payload, 1);
            if (reqR && payload[reqR.next]) {
              this._sendPacket(new Uint8Array([MSG.REQUEST_FAILURE]));
            }
            continue;
          }

          // All other packets go to the queue
          if (this._packetWaiters.length) {
            this._packetWaiters.shift()({ payload });
          } else {
            this._packetQueue.push({ payload });
          }
        }
      } catch (err) {
        if (this._readerRunning) {
          this._readerRunning = false;
          for (const w of this._packetWaiters.splice(0)) w({ error: err });
          for (const ch of Object.values(this._channels)) {
            ch.closed = true;
            ch.eof = true;
            for (const w of ch.dataWaiters.splice(0)) w(null);
            for (const w of ch.extWaiters.splice(0)) w(null);
            for (const w of ch.closeWaiters.splice(0)) w();
          }
        }
      }
    };

    readLoop();
  }

  /** Read next non-channel packet from the background reader. */
  _readPacketQueued() {
    if (this._packetQueue.length) {
      const item = this._packetQueue.shift();
      if (item.error) return Promise.reject(item.error);
      return Promise.resolve(item.payload);
    }
    return new Promise((resolve, reject) => {
      this._packetWaiters.push((item) => {
        if (item.error) reject(item.error);
        else resolve(item.payload);
      });
    });
  }

  // ---- Public API ----

  /**
   * Connect to an SSH server.
   * @param {number} port - SSH port
   * @param {string} host - SSH host
   * @param {object} opts - { username, password, privateKey, hostVerifier }
   */
  async connect(port = 22, host = "localhost", opts = {}) {
    const { username = "root", password, privateKey, hostVerifier } = opts;

    // TCP connect
    await new Promise((resolve, reject) => {
      this._sock = new ProxySocket(this._proxyUrl);
      this._sock.on("data", (c) => { this._append(c); this._drain(); });
      this._sock.on("error", reject);
      this._sock.connect(port, host, () => resolve());
    });

    // Version exchange
    this._sock.write(enc.encode(CLIENT_VERSION + "\r\n"));
    const serverVersion = await this._readLine();
    if (!serverVersion.startsWith("SSH-2.0-")) {
      throw new Error(`Unsupported server version: ${serverVersion}`);
    }

    // Send KEXINIT
    const clientKexInit = buildKexInit();
    await this._sendPacket(clientKexInit);

    // Receive server KEXINIT
    const serverKexInit = await this._readPacket();
    if (serverKexInit[0] !== MSG.KEXINIT) {
      throw new Error(`Expected KEXINIT, got ${serverKexInit[0]}`);
    }

    // Parse and negotiate algorithms
    const serverAlgos = parseKexInit(serverKexInit);

    // Check for strict KEX support
    this._strictKex = serverAlgos.kex.includes(STRICT_KEX_S);

    const kex = negotiate(KEX_ALGOS, serverAlgos.kex);
    const hostKeyAlgo = negotiate(HOST_KEY_ALGOS, serverAlgos.hostKey);
    const cipherCS = negotiate(CIPHERS, serverAlgos.cipherCS);
    const cipherSC = negotiate(CIPHERS, serverAlgos.cipherSC);
    const macCS = negotiate(MACS, serverAlgos.macCS);
    const macSC = negotiate(MACS, serverAlgos.macSC);

    if (!kex || !hostKeyAlgo || !cipherCS || !cipherSC || !macCS || !macSC) {
      throw new Error(`Algorithm negotiation failed: kex=${kex} hostKey=${hostKeyAlgo} cipherCS=${cipherCS} cipherSC=${cipherSC} macCS=${macCS} macSC=${macSC}`);
    }

    this._etm = macCS.includes("etm");

    // ECDH key exchange
    const ecdh = await generateECDH();
    await this._sendPacket(concat(
      new Uint8Array([MSG.KEXECDH_INIT]),
      sshString(ecdh.publicKey),
    ));

    // Receive KEXECDH_REPLY
    const kexReply = await this._readPacket();
    if (kexReply[0] !== MSG.KEXECDH_REPLY) {
      throw new Error(`Expected KEXECDH_REPLY, got ${kexReply[0]}`);
    }

    let off = 1;
    const hostKeyBlobR = readSSHString(kexReply, off); off = hostKeyBlobR.next;
    const serverPubR = readSSHString(kexReply, off); off = serverPubR.next;
    const sigR = readSSHString(kexReply, off);

    const hostKeyBlob = hostKeyBlobR.data;
    const serverPub = serverPubR.data;
    const sig = sigR.data;

    // Optional host key verification callback
    if (hostVerifier) {
      const ok = await hostVerifier(hostKeyBlob);
      if (!ok) throw new Error("Host key verification failed");
    }

    // Compute shared secret
    const K = await computeSharedSecret(ecdh.privateKey, serverPub);

    // Compute exchange hash
    const H = await computeExchangeHash(
      enc.encode(CLIENT_VERSION),
      enc.encode(serverVersion),
      clientKexInit,
      serverKexInit,
      hostKeyBlob,
      ecdh.publicKey,
      serverPub,
      K,
    );

    // Verify host key signature
    const verified = await verifyHostKey(hostKeyBlob, sig, H);
    if (!verified) throw new Error("Host key signature verification failed");

    // Session ID is the first exchange hash
    if (!this._sessionId) this._sessionId = H;

    // Derive keys
    const keys = await deriveKeys(K, H, this._sessionId, cipherCS, cipherSC);

    // Send NEWKEYS
    await this._sendPacket(new Uint8Array([MSG.NEWKEYS]));

    // Receive NEWKEYS
    const newkeys = await this._readPacket();
    if (newkeys[0] !== MSG.NEWKEYS) {
      throw new Error(`Expected NEWKEYS, got ${newkeys[0]}`);
    }

    // Activate encryption
    const cipherKeyLen = { "aes256-ctr": 256, "aes128-ctr": 128 };
    this._sendCipherKey = await crypto.subtle.importKey(
      "raw", keys.csKey, { name: "AES-CTR", length: cipherKeyLen[cipherCS] }, false, ["encrypt"]
    );
    this._recvCipherKey = await crypto.subtle.importKey(
      "raw", keys.scKey, { name: "AES-CTR", length: cipherKeyLen[cipherSC] }, false, ["encrypt", "decrypt"]
    );
    this._sendCounter = keys.csIV.slice();
    this._recvCounter = keys.scIV.slice();
    this._sendMacKey = await hmacSha256Import(keys.csMacKey);
    this._recvMacKey = await hmacSha256Import(keys.scMacKey);
    this._encrypted = true;

    // Strict KEX: reset sequence numbers
    if (this._strictKex) {
      this._sendSeq = 0;
      this._recvSeq = 0;
    }

    // Authenticate (EXT_INFO is consumed transparently by _readPacket)
    await this._authenticate(username, { password, privateKey });

    // Start background packet reader
    this._startPacketReader();

    return this;
  }

  /**
   * Execute a command and return {stdout, stderr, code}.
   */
  async exec(command) {
    const ch = await this._openChannel("session");

    // Send exec request
    await this._sendPacket(concat(
      new Uint8Array([MSG.CHANNEL_REQUEST]),
      u32be(ch.remoteId),
      sshString("exec"),
      new Uint8Array([1]), // want_reply
      sshString(command),
    ));

    // Wait for success/failure
    const reply = await this._readPacketQueued();
    if (reply[0] === MSG.CHANNEL_FAILURE) {
      throw new Error("Exec request failed");
    }
    // MSG.CHANNEL_SUCCESS - proceed

    // Collect stdout and stderr
    const stdoutParts = [];
    const stderrParts = [];

    const readStdout = async () => {
      while (true) {
        const data = await this._channelRead(ch);
        if (data === null) break;
        stdoutParts.push(data);
      }
    };

    const readStderr = async () => {
      while (true) {
        const data = await this._channelReadExt(ch);
        if (data === null) break;
        stderrParts.push(data);
      }
    };

    await Promise.all([readStdout(), readStderr()]);

    // Wait for channel close
    if (!ch.closed) {
      await this._channelClose(ch);
    }

    const stdout = dec.decode(stdoutParts.length ? concat(...stdoutParts) : new Uint8Array(0));
    const stderr = dec.decode(stderrParts.length ? concat(...stderrParts) : new Uint8Array(0));

    return { stdout, stderr, code: ch.exitCode ?? -1 };
  }

  /**
   * Open an interactive shell.
   * @param {object} opts - { cols, rows, term }
   * @returns {{ write, read, resize, close }}
   */
  async shell(opts = {}) {
    const { cols = 80, rows = 24, term = "xterm-256color" } = opts;
    const ch = await this._openChannel("session");

    // Request PTY
    await this._sendPacket(concat(
      new Uint8Array([MSG.CHANNEL_REQUEST]),
      u32be(ch.remoteId),
      sshString("pty-req"),
      new Uint8Array([1]), // want_reply
      sshString(term),
      u32be(cols),
      u32be(rows),
      u32be(0), // pixel width
      u32be(0), // pixel height
      sshString(new Uint8Array(0)), // terminal modes (empty)
    ));

    const ptyReply = await this._readPacketQueued();
    if (ptyReply[0] === MSG.CHANNEL_FAILURE) {
      throw new Error("PTY request failed");
    }

    // Request shell
    await this._sendPacket(concat(
      new Uint8Array([MSG.CHANNEL_REQUEST]),
      u32be(ch.remoteId),
      sshString("shell"),
      new Uint8Array([1]), // want_reply
    ));

    const shellReply = await this._readPacketQueued();
    if (shellReply[0] === MSG.CHANNEL_FAILURE) {
      throw new Error("Shell request failed");
    }

    return {
      write: (data) => this._channelWrite(ch, data),
      read: () => this._channelRead(ch),
      resize: (newCols, newRows) => this._sendPacket(concat(
        new Uint8Array([MSG.CHANNEL_REQUEST]),
        u32be(ch.remoteId),
        sshString("window-change"),
        new Uint8Array([0]), // no reply
        u32be(newCols),
        u32be(newRows),
        u32be(0),
        u32be(0),
      )),
      close: () => this._channelClose(ch),
      channel: ch,
    };
  }

  /** Gracefully disconnect. */
  async disconnect() {
    this._readerRunning = false;
    try {
      await this._sendPacket(concat(
        new Uint8Array([MSG.DISCONNECT]),
        u32be(11), // SSH_DISCONNECT_BY_APPLICATION
        sshString("bye"),
        sshString(""),
      ));
    } catch { /* ignore */ }
    if (this._sock) this._sock.end();
  }
}
