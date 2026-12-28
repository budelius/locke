/**
 * Bitwarden symmetric encryption: legacy type 2 and V2 (type 7) keys.
 *
 * V1 accounts use a 64-byte AES-256-CBC + HMAC-SHA256 user key and
 * `2.iv|ct|mac` strings. V2 accounts use an XAES-256-GCM (current clients) or
 * XChaCha20-Poly1305 (earlier V2) COSE key and `7.<base64 COSE_Encrypt0>`
 * strings. In both, the token response `Key` is a type 2 string under the
 * stretched master key; it unwraps to 64 bytes (V1) or a COSE_Key padded to
 * more than 64 bytes (V2).
 *
 * Current clients may store a whole item as a sealed blob in `cipher.data`:
 * a DataEnvelope (AES-256-GCM COSE_Encrypt0 of padded CBOR) whose
 * content-encryption key is wrapped by the item key. See `openCipherBlob`.
 *
 * Mirrors python/locke/bitwarden_crypto.py and bitwarden/sdk-internal
 * (bitwarden-crypto, bitwarden-vault). Node has ChaCha20-Poly1305 and
 * AES-GCM but neither extended-nonce variant, so HChaCha20
 * (draft-irtf-cfrg-xchacha-03) and the XAES-256-GCM key derivation
 * (https://c2sp.org/XAES-256-GCM) are implemented here.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

export const ENC_TYPE_AES_CBC_HMAC = 2;
export const ENC_TYPE_COSE_ENCRYPT0 = 7;
export const COSE_ALG_A256GCM = 3;
export const COSE_ALG_XCHACHA20_POLY1305 = -70000;
export const COSE_ALG_XAES_256_GCM = -70010;
export const CONTENT_TYPE_PADDED_UTF8 = "application/x.bitwarden.utf8-padded";
export const CONTENT_TYPE_LEGACY_KEY = "application/x.bitwarden.legacy-key";
export const CONTENT_TYPE_PADDED_CBOR = "application/x.bitwarden.cbor-padded";
export const DATA_ENVELOPE_VAULT_ITEM = 1;
export const COAP_COSE_KEY = 101;
export const COAP_OCTET_STREAM = 42;

const HDR_ALG = 1;
const HDR_CONTENT_TYPE = 3;
const HDR_KID = 4;
const HDR_IV = 5;
const KEY_KTY = 1;
const KEY_KID = 2;
const KEY_ALG = 3;
const KEY_OPS = 4;
const KEY_K = -1;
const TEXT_PAD_BLOCK = 32;
const LEGACY_KEY_LEN = 64;
const COSE_ENCRYPT0_TAG = 16;
const DATA_ENVELOPE_PAD = 64;
const HDR_SAFE_CONTENT_NAMESPACE = -80001;
const HDR_SAFE_OBJECT_NAMESPACE = -80002;
const SAFE_OBJECT_DATA_ENVELOPE = 2;
const CIPHER_BLOB_FORMAT_VERSION = 1;

/** Thrown for Bitwarden formats locke does not implement. */
export class UnsupportedEncryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsupportedEncryptionError";
  }
}

export interface LegacyKey {
  kind: "legacy";
  encKey: Buffer;
  macKey: Buffer;
}

export interface XChaCha20Poly1305Key {
  kind: "xchacha20poly1305";
  key: Buffer;
  keyId: Buffer;
}

export interface XAes256GcmKey {
  kind: "xaes256gcm";
  key: Buffer;
  keyId: Buffer;
}

/** AES-256-GCM COSE key: the content-encryption key of a DataEnvelope. */
export interface Aes256GcmKey {
  kind: "aes256gcm";
  key: Buffer;
  keyId: Buffer;
}

export type CoseSymmetricKey = XChaCha20Poly1305Key | XAes256GcmKey | Aes256GcmKey;
export type SymmetricKey = LegacyKey | CoseSymmetricKey;

const COSE_KEY_ALGS: Record<CoseSymmetricKey["kind"], { alg: number; nonceLen: number }> = {
  xchacha20poly1305: { alg: COSE_ALG_XCHACHA20_POLY1305, nonceLen: 24 },
  xaes256gcm: { alg: COSE_ALG_XAES_256_GCM, nonceLen: 24 },
  aes256gcm: { alg: COSE_ALG_A256GCM, nonceLen: 12 },
};

function kindForAlg(alg: CborValue | undefined): CoseSymmetricKey["kind"] | null {
  for (const [kind, spec] of Object.entries(COSE_KEY_ALGS)) {
    if (spec.alg === alg) return kind as CoseSymmetricKey["kind"];
  }
  return null;
}

export function legacyKey(encKey: Buffer, macKey: Buffer): LegacyKey {
  return { kind: "legacy", encKey, macKey };
}

export function xchachaKey(key: Buffer, keyId: Buffer): XChaCha20Poly1305Key {
  return { kind: "xchacha20poly1305", key, keyId };
}

export function xaesKey(key: Buffer, keyId: Buffer): XAes256GcmKey {
  return { kind: "xaes256gcm", key, keyId };
}

export function aesGcmKey(key: Buffer, keyId: Buffer): Aes256GcmKey {
  return { kind: "aes256gcm", key, keyId };
}

// --- minimal CBOR (RFC 8949) ---------------------------------------------------

export class CborTag {
  constructor(
    public tag: number,
    public value: CborValue,
  ) {}
}

export type CborValue =
  | number
  | boolean
  | null
  | Buffer
  | string
  | CborValue[]
  | Map<CborValue, CborValue>
  | CborTag;

function cborHead(major: number, value: number): Buffer {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 0x100) return Buffer.from([(major << 5) | 24, value]);
  if (value < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(value, 1);
    return b;
  }
  if (value < 0x100000000) {
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(value, 1);
    return b;
  }
  throw new Error("CBOR integer too large");
}

export function cborEncode(value: CborValue): Buffer {
  if (value === null) return Buffer.from([0xf6]);
  if (typeof value === "boolean") return Buffer.from([value ? 0xf5 : 0xf4]);
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("CBOR floats are not supported");
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value]);
  if (typeof value === "string") {
    const raw = Buffer.from(value, "utf8");
    return Buffer.concat([cborHead(3, raw.length), raw]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([cborHead(4, value.length), ...value.map(cborEncode)]);
  }
  if (value instanceof Map) {
    const parts: Buffer[] = [cborHead(5, value.size)];
    for (const [k, v] of value) parts.push(cborEncode(k), cborEncode(v));
    return Buffer.concat(parts);
  }
  if (value instanceof CborTag) {
    return Buffer.concat([cborHead(6, value.tag), cborEncode(value.value)]);
  }
  throw new Error("cannot CBOR-encode this value");
}

export function cborDecode(data: Buffer): CborValue {
  const [value, end] = cborItem(data, 0);
  if (end !== data.length) throw new Error("trailing bytes after CBOR item");
  return value;
}

function cborItem(data: Buffer, pos: number): [CborValue, number] {
  if (pos >= data.length) throw new Error("truncated CBOR");
  const initial = data[pos];
  const major = initial >> 5;
  const info = initial & 0x1f;
  pos += 1;
  if (major === 7) {
    if (info >= 20 && info <= 23) return [info === 20 ? false : info === 21 ? true : null, pos];
    if (info >= 25 && info <= 27) {
      const size = 1 << (info - 24);
      if (pos + size > data.length) throw new Error("truncated CBOR");
      const value =
        size === 2 ? halfToNumber(data.readUInt16BE(pos)) : size === 4 ? data.readFloatBE(pos) : data.readDoubleBE(pos);
      return [value, pos + size];
    }
    throw new Error("unsupported CBOR simple value");
  }
  let arg: number;
  if (info < 24) {
    arg = info;
  } else if (info >= 24 && info <= 27) {
    const size = 1 << (info - 24);
    if (pos + size > data.length) throw new Error("truncated CBOR");
    if (size === 8) {
      const big = data.readBigUInt64BE(pos);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("CBOR integer too large");
      arg = Number(big);
    } else {
      arg = data.readUIntBE(pos, size);
    }
    pos += size;
  } else {
    throw new Error("unsupported CBOR encoding (indefinite length or float)");
  }

  switch (major) {
    case 0:
      return [arg, pos];
    case 1:
      return [-1 - arg, pos];
    case 2:
    case 3: {
      if (pos + arg > data.length) throw new Error("truncated CBOR");
      const raw = data.subarray(pos, pos + arg);
      return [major === 2 ? Buffer.from(raw) : raw.toString("utf8"), pos + arg];
    }
    case 4: {
      const items: CborValue[] = [];
      for (let i = 0; i < arg; i++) {
        const [item, next] = cborItem(data, pos);
        items.push(item);
        pos = next;
      }
      return [items, pos];
    }
    case 5: {
      const map = new Map<CborValue, CborValue>();
      for (let i = 0; i < arg; i++) {
        const [k, afterKey] = cborItem(data, pos);
        const [v, afterValue] = cborItem(data, afterKey);
        map.set(k, v);
        pos = afterValue;
      }
      return [map, pos];
    }
    case 6: {
      const [inner, next] = cborItem(data, pos);
      return [new CborTag(arg, inner), next];
    }
    default:
      throw new Error("unsupported CBOR simple value");
  }
}

function halfToNumber(h: number): number {
  const sign = h & 0x8000 ? -1 : 1;
  const exp = (h >> 10) & 0x1f;
  const frac = h & 0x3ff;
  if (exp === 0) return sign * frac * 2 ** -24;
  if (exp === 31) return frac ? NaN : sign * Infinity;
  return sign * (1 + frac / 1024) * 2 ** (exp - 15);
}

/** Convert decoded CBOR (maps with string keys) to plain JSON-like values. */
export function cborToJs(value: CborValue): unknown {
  if (value instanceof Map) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of value) out[String(k)] = cborToJs(v);
    return out;
  }
  if (Array.isArray(value)) return value.map(cborToJs);
  if (value instanceof CborTag) return cborToJs(value.value);
  return value;
}

/** Inverse of `cborToJs` for JSON-like values (objects become string-keyed maps). */
export function jsToCbor(value: unknown): CborValue {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) return value.map(jsToCbor);
  if (Buffer.isBuffer(value)) return value;
  if (typeof value === "object") {
    return new Map<CborValue, CborValue>(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, jsToCbor(v)]),
    );
  }
  return value as CborValue;
}

// --- XAES-256-GCM (https://c2sp.org/XAES-256-GCM) --------------------------------

function xaesDerive(key: Buffer, nonce: Buffer): [Buffer, Buffer] {
  if (key.length !== 32 || nonce.length !== 24) {
    throw new Error("XAES-256-GCM needs a 32-byte key and 24-byte nonce");
  }
  // Single AES block operations for the CMAC subkey and the SP 800-108r1 KDF.
  const block = (input: Buffer): Buffer => {
    const c = createCipheriv("aes-256-ecb", key, null);
    c.setAutoPadding(false);
    return Buffer.concat([c.update(input), c.final()]);
  };
  const l = block(Buffer.alloc(16));
  const k1 = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) k1[i] = ((l[i] << 1) | (i < 15 ? l[i + 1] >> 7 : 0)) & 0xff;
  if (l[0] & 0x80) k1[15] ^= 0x87;
  const m = (counter: number): Buffer => {
    const input = Buffer.concat([Buffer.from([0, counter, 0x58, 0]), nonce.subarray(0, 12)]);
    for (let i = 0; i < 16; i++) input[i] ^= k1[i];
    return block(input);
  };
  return [Buffer.concat([m(1), m(2)]), nonce.subarray(12)];
}

function aesGcmEncrypt(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function aesGcmDecrypt(key: Buffer, nonce: Buffer, ciphertext: Buffer, aad: Buffer): Buffer {
  if (ciphertext.length < 16) throw new Error("ciphertext shorter than the tag");
  const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
}

export function xaes256gcmEncrypt(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const [derived, gcmNonce] = xaesDerive(key, nonce);
  return aesGcmEncrypt(derived, gcmNonce, plaintext, aad);
}

export function xaes256gcmDecrypt(key: Buffer, nonce: Buffer, ciphertext: Buffer, aad: Buffer): Buffer {
  const [derived, gcmNonce] = xaesDerive(key, nonce);
  return aesGcmDecrypt(derived, gcmNonce, ciphertext, aad);
}

function aeadEncrypt(key: CoseSymmetricKey, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  if (key.kind === "xchacha20poly1305") return xchacha20poly1305Encrypt(key.key, nonce, plaintext, aad);
  if (key.kind === "xaes256gcm") return xaes256gcmEncrypt(key.key, nonce, plaintext, aad);
  return aesGcmEncrypt(key.key, nonce, plaintext, aad);
}

function aeadDecrypt(key: CoseSymmetricKey, nonce: Buffer, ciphertext: Buffer, aad: Buffer): Buffer {
  if (key.kind === "xchacha20poly1305") return xchacha20poly1305Decrypt(key.key, nonce, ciphertext, aad);
  if (key.kind === "xaes256gcm") return xaes256gcmDecrypt(key.key, nonce, ciphertext, aad);
  return aesGcmDecrypt(key.key, nonce, ciphertext, aad);
}

// --- XChaCha20-Poly1305 ---------------------------------------------------------

function rotl(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl(s[b] ^ s[c], 7);
}

/** HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha-03 section 2.2). */
export function hchacha20(key: Buffer, nonce16: Buffer): Buffer {
  if (key.length !== 32 || nonce16.length !== 16) {
    throw new Error("HChaCha20 needs a 32-byte key and 16-byte nonce");
  }
  const s = new Uint32Array(16);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  for (let i = 0; i < 10; i++) {
    quarterRound(s, 0, 4, 8, 12);
    quarterRound(s, 1, 5, 9, 13);
    quarterRound(s, 2, 6, 10, 14);
    quarterRound(s, 3, 7, 11, 15);
    quarterRound(s, 0, 5, 10, 15);
    quarterRound(s, 1, 6, 11, 12);
    quarterRound(s, 2, 7, 8, 13);
    quarterRound(s, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((idx, i) => out.writeUInt32LE(s[idx], i * 4));
  return out;
}

function xchachaParts(key: Buffer, nonce: Buffer): [Buffer, Buffer] {
  if (nonce.length !== 24) throw new Error("XChaCha20-Poly1305 needs a 24-byte nonce");
  return [
    hchacha20(key, nonce.subarray(0, 16)),
    Buffer.concat([Buffer.alloc(4), nonce.subarray(16)]),
  ];
}

export function xchacha20poly1305Encrypt(
  key: Buffer,
  nonce: Buffer,
  plaintext: Buffer,
  aad: Buffer,
): Buffer {
  const [subkey, chachaNonce] = xchachaParts(key, nonce);
  const cipher = createCipheriv("chacha20-poly1305", subkey, chachaNonce, {
    authTagLength: 16,
  });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function xchacha20poly1305Decrypt(
  key: Buffer,
  nonce: Buffer,
  ciphertext: Buffer,
  aad: Buffer,
): Buffer {
  if (ciphertext.length < 16) throw new Error("ciphertext shorter than the tag");
  const [subkey, chachaNonce] = xchachaParts(key, nonce);
  const decipher = createDecipheriv("chacha20-poly1305", subkey, chachaNonce, {
    authTagLength: 16,
  });
  const body = ciphertext.subarray(0, ciphertext.length - 16);
  decipher.setAAD(aad, { plaintextLength: body.length });
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

// --- padding, keys ----------------------------------------------------------------

function pad(data: Buffer, minLength: number): Buffer {
  const n = Math.max(minLength - data.length, 1);
  if (n > 255) throw new Error("padding longer than 255 bytes");
  return Buffer.concat([data, Buffer.alloc(n, n)]);
}

function unpad(data: Buffer): Buffer {
  const n = data.length ? data[data.length - 1] : 0;
  if (n === 0 || n > data.length) throw new Error("invalid padding");
  return data.subarray(0, data.length - n);
}

function asMap(value: CborValue, what: string): Map<CborValue, CborValue> {
  if (!(value instanceof Map)) throw new Error(`${what} is not a CBOR map`);
  return value;
}

export function parseCoseKey(data: Buffer): SymmetricKey {
  const map = asMap(cborDecode(data), "COSE key");
  const alg = map.get(KEY_ALG);
  const k = map.get(KEY_K);
  const kid = map.get(KEY_KID);
  if (!Buffer.isBuffer(k)) throw new Error("COSE key has no key material");
  const kind = kindForAlg(alg);
  if (kind === null) {
    throw new UnsupportedEncryptionError(`unsupported COSE key algorithm ${String(alg)}`);
  }
  if (k.length !== 32 || !Buffer.isBuffer(kid) || kid.length !== 16) {
    throw new Error(`invalid COSE key for algorithm ${String(alg)}`);
  }
  return { kind, key: k, keyId: kid };
}

/** Decode a key in Bitwarden's "legacy key bytes" form (64 bytes or padded COSE). */
export function parseKeyBytes(raw: Buffer): SymmetricKey {
  if (raw.length === LEGACY_KEY_LEN) {
    return legacyKey(Buffer.from(raw.subarray(0, 32)), Buffer.from(raw.subarray(32)));
  }
  if (raw.length === 32) {
    throw new UnsupportedEncryptionError("AES-256-CBC keys without HMAC are not supported");
  }
  if (raw.length > LEGACY_KEY_LEN) return parseCoseKey(unpad(raw));
  throw new Error(`invalid symmetric key length ${raw.length}`);
}

export function encodeKeyBytes(key: SymmetricKey): Buffer {
  if (key.kind === "legacy") return Buffer.concat([key.encKey, key.macKey]);
  const coseKey = cborEncode(
    new Map<CborValue, CborValue>([
      [KEY_KTY, 4],
      [KEY_KID, key.keyId],
      [KEY_ALG, COSE_KEY_ALGS[key.kind].alg],
      [KEY_OPS, [3, 4, 5, 6]],
      [KEY_K, key.key],
    ]),
  );
  return pad(coseKey, LEGACY_KEY_LEN + 1);
}

// --- encrypted strings -----------------------------------------------------------

export function encType(encString: string): number {
  const dot = encString.indexOf(".");
  if (dot === -1) throw new Error("invalid encrypted string format: no type prefix");
  return parseInt(encString.slice(0, dot), 10);
}

function body(encString: string): string {
  return encString.slice(encString.indexOf(".") + 1);
}

export function encryptType2(data: Buffer, key: LegacyKey): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.encKey, iv);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const mac = createHmac("sha256", key.macKey).update(Buffer.concat([iv, ct])).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

function decryptType2(encBody: string, key: LegacyKey): Buffer {
  const segments = encBody.split("|");
  if (segments.length !== 3) {
    throw new Error(`expected 3 segments (iv|ct|mac), got ${segments.length}`);
  }
  const [iv, ct, mac] = segments.map((s) => Buffer.from(s, "base64"));
  const expected = createHmac("sha256", key.macKey).update(Buffer.concat([iv, ct])).digest();
  if (mac.length !== expected.length || !timingSafeEqual(mac, expected)) {
    throw new Error("HMAC verification failed");
  }
  const decipher = createDecipheriv("aes-256-cbc", key.encKey, iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function encStructure(protectedBytes: Buffer): Buffer {
  return cborEncode(["Encrypt0", protectedBytes, Buffer.alloc(0)]);
}

/**
 * Authenticate and decrypt a COSE_Encrypt0 message without unpadding. The
 * protected algorithm must be exactly the key's, and the key id must match.
 */
function openCoseEncrypt0(
  data: Buffer,
  key: CoseSymmetricKey,
): { plaintext: Buffer; prot: Map<CborValue, CborValue> } {
  let message = cborDecode(data);
  if (message instanceof CborTag) {
    if (message.tag !== COSE_ENCRYPT0_TAG) throw new Error(`unexpected CBOR tag ${message.tag}`);
    message = message.value;
  }
  if (!Array.isArray(message) || message.length !== 3) {
    throw new Error("COSE_Encrypt0 must be a 3-element array");
  }
  const [protectedBytes, unprotectedValue, ciphertext] = message;
  if (!Buffer.isBuffer(protectedBytes) || !Buffer.isBuffer(ciphertext)) {
    throw new Error("malformed COSE_Encrypt0");
  }
  const prot = protectedBytes.length
    ? asMap(cborDecode(protectedBytes), "protected header")
    : new Map<CborValue, CborValue>();
  const unprot = asMap(unprotectedValue, "unprotected header");

  const alg = prot.get(HDR_ALG);
  if (alg === undefined) throw new Error("COSE_Encrypt0 has no algorithm");
  if (kindForAlg(alg) === null) {
    throw new UnsupportedEncryptionError(`unsupported COSE algorithm ${String(alg)}`);
  }
  const spec = COSE_KEY_ALGS[key.kind];
  if (alg !== spec.alg) {
    throw new Error(`COSE algorithm ${String(alg)} does not match the key (${spec.alg})`);
  }
  const kid = prot.get(HDR_KID);
  if (!Buffer.isBuffer(kid) || !kid.equals(key.keyId)) {
    throw new Error("COSE key id does not match the key");
  }
  const nonce = unprot.get(HDR_IV);
  if (!Buffer.isBuffer(nonce) || nonce.length !== spec.nonceLen) {
    throw new Error(`COSE_Encrypt0 has no ${spec.nonceLen}-byte nonce`);
  }
  const plaintext = aeadDecrypt(key, nonce, ciphertext, encStructure(protectedBytes));
  return { plaintext, prot };
}

/** Decrypt a COSE_Encrypt0 message; returns plaintext and content type. */
export function decryptCoseEncrypt0(
  data: Buffer,
  key: CoseSymmetricKey,
): { plaintext: Buffer; contentType: CborValue } {
  const opened = openCoseEncrypt0(data, key);
  const contentType = opened.prot.get(HDR_CONTENT_TYPE);
  if (contentType === undefined) throw new Error("COSE_Encrypt0 has no content type");
  const plaintext = contentType === CONTENT_TYPE_PADDED_UTF8 ? unpad(opened.plaintext) : opened.plaintext;
  return { plaintext, contentType };
}

/** Build a COSE_Encrypt0 message; `plaintext` must already be padded. */
export function encryptCoseEncrypt0(
  plaintext: Buffer,
  key: CoseSymmetricKey,
  contentType: CborValue,
  extraProtected: Array<[CborValue, CborValue]> = [],
): Buffer {
  const spec = COSE_KEY_ALGS[key.kind];
  const protectedBytes = cborEncode(
    new Map<CborValue, CborValue>([
      [HDR_ALG, spec.alg],
      [HDR_CONTENT_TYPE, contentType],
      [HDR_KID, key.keyId],
      ...extraProtected,
    ]),
  );
  const nonce = randomBytes(spec.nonceLen);
  const ciphertext = aeadEncrypt(key, nonce, plaintext, encStructure(protectedBytes));
  return cborEncode([protectedBytes, new Map<CborValue, CborValue>([[HDR_IV, nonce]]), ciphertext]);
}

/** Decrypt a `2.` or `7.` Bitwarden encrypted string with `key`. */
export function decrypt(encString: string, key: SymmetricKey): Buffer {
  if (!encString) return Buffer.alloc(0);
  const kind = encType(encString);
  if (kind === ENC_TYPE_AES_CBC_HMAC) {
    if (key.kind !== "legacy") throw new Error("type 2 data needs a legacy AES-CBC-HMAC key");
    return decryptType2(body(encString), key);
  }
  if (kind === ENC_TYPE_COSE_ENCRYPT0) {
    if (key.kind === "legacy") {
      throw new UnsupportedEncryptionError("type 7 data with a legacy key is not supported");
    }
    return decryptCoseEncrypt0(Buffer.from(body(encString), "base64"), key).plaintext;
  }
  throw new UnsupportedEncryptionError(`unsupported encryption type ${kind}`);
}

/** Unwrap a key (user key, cipher item key) protected by `wrappingKey`. */
export function decryptKey(encString: string, wrappingKey: SymmetricKey): SymmetricKey {
  if (encType(encString) === ENC_TYPE_COSE_ENCRYPT0) {
    if (wrappingKey.kind === "legacy") {
      throw new UnsupportedEncryptionError("type 7 data with a legacy key is not supported");
    }
    const { plaintext, contentType } = decryptCoseEncrypt0(
      Buffer.from(body(encString), "base64"),
      wrappingKey,
    );
    return contentType === COAP_COSE_KEY ? parseCoseKey(plaintext) : parseKeyBytes(plaintext);
  }
  return parseKeyBytes(decrypt(encString, wrappingKey));
}

/** Encrypt UTF-8 text the way a current Bitwarden client does for `key`. */
export function encryptText(plaintext: string, key: SymmetricKey): string {
  const data = Buffer.from(plaintext, "utf8");
  if (key.kind === "legacy") return encryptType2(data, key);
  const padded = pad(data, TEXT_PAD_BLOCK * (1 + Math.floor(data.length / TEXT_PAD_BLOCK)));
  return `7.${encryptCoseEncrypt0(padded, key, CONTENT_TYPE_PADDED_UTF8).toString("base64")}`;
}

/** Wrap `key` the way clients do: type 2 under a legacy key, else type 7. */
export function encryptKey(key: SymmetricKey, wrappingKey: SymmetricKey): string {
  if (wrappingKey.kind === "legacy") return encryptType2(encodeKeyBytes(key), wrappingKey);
  const [contentType, raw] =
    key.kind === "legacy"
      ? [CONTENT_TYPE_LEGACY_KEY, encodeKeyBytes(key)]
      : [COAP_COSE_KEY, unpad(encodeKeyBytes(key))];
  return `7.${encryptCoseEncrypt0(raw, wrappingKey, contentType).toString("base64")}`;
}

// --- sealed cipher blobs (bitwarden-vault cipher/blob, safe/data_envelope.rs) ----

/** Whether a cipher's `data` is a sealed blob (a JSON object with `format_version`). */
export function isCipherBlob(data: unknown): data is string {
  if (typeof data !== "string" || !data.includes("format_version")) return false;
  try {
    const parsed: unknown = JSON.parse(data);
    return typeof parsed === "object" && parsed !== null && "format_version" in parsed;
  } catch {
    return false;
  }
}

/** Decrypt a DataEnvelope and return its decoded CBOR content. */
export function openDataEnvelope(envelope: Buffer, cek: SymmetricKey, namespace: number): CborValue {
  if (cek.kind === "legacy") {
    throw new UnsupportedEncryptionError("a DataEnvelope needs a COSE content-encryption key");
  }
  const { plaintext, prot } = openCoseEncrypt0(envelope, cek);
  if (prot.get(HDR_SAFE_OBJECT_NAMESPACE) !== SAFE_OBJECT_DATA_ENVELOPE) {
    throw new Error("COSE message is not a DataEnvelope");
  }
  if (prot.get(HDR_SAFE_CONTENT_NAMESPACE) !== namespace) {
    throw new Error("DataEnvelope belongs to a different namespace");
  }
  if (prot.get(HDR_CONTENT_TYPE) !== CONTENT_TYPE_PADDED_CBOR) {
    throw new UnsupportedEncryptionError("unsupported DataEnvelope content type");
  }
  return cborDecode(unpad(plaintext));
}

/** Inverse of `openDataEnvelope` (used for tests). */
export function sealDataEnvelope(content: CborValue, cek: CoseSymmetricKey, namespace: number): Buffer {
  return encryptCoseEncrypt0(pad(cborEncode(content), DATA_ENVELOPE_PAD), cek, CONTENT_TYPE_PADDED_CBOR, [
    [HDR_SAFE_OBJECT_NAMESPACE, SAFE_OBJECT_DATA_ENVELOPE],
    [HDR_SAFE_CONTENT_NAMESPACE, namespace],
  ]);
}

/** Decrypted `CipherBlobV1` content (camelCase, as the SDK serializes it). */
export interface CipherBlobContent {
  name?: string;
  notes?: string | null;
  typeData?: {
    type?: string;
    username?: string | null;
    password?: string | null;
    uris?: Array<{ uri?: string | null }>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/** Decrypt a sealed cipher blob (`cipher.data`) with the item key. */
export function openCipherBlob(data: string, itemKey: SymmetricKey): CipherBlobContent {
  const sealed = JSON.parse(data) as { format_version?: unknown; wrapped_cek: string; envelope: string };
  if (sealed.format_version !== CIPHER_BLOB_FORMAT_VERSION) {
    throw new UnsupportedEncryptionError(
      `unsupported cipher blob format version ${String(sealed.format_version)}`,
    );
  }
  const cek = decryptKey(sealed.wrapped_cek, itemKey);
  const blob = cborToJs(
    openDataEnvelope(Buffer.from(sealed.envelope, "base64"), cek, DATA_ENVELOPE_VAULT_ITEM),
  ) as { version?: unknown; content?: unknown };
  if (typeof blob !== "object" || blob === null || blob.version !== "1") {
    throw new UnsupportedEncryptionError("unsupported cipher blob version");
  }
  if (typeof blob.content !== "object" || blob.content === null) {
    throw new Error("cipher blob has no content");
  }
  return blob.content as CipherBlobContent;
}

/** Inverse of `openCipherBlob` (used for tests). */
export function sealCipherBlob(content: object, itemKey: SymmetricKey, cek: CoseSymmetricKey): string {
  const envelope = sealDataEnvelope(jsToCbor({ version: "1", content }), cek, DATA_ENVELOPE_VAULT_ITEM);
  return JSON.stringify({
    format_version: CIPHER_BLOB_FORMAT_VERSION,
    wrapped_cek: encryptKey(cek, itemKey),
    envelope: envelope.toString("base64"),
  });
}
