/**
 * Bitwarden symmetric encryption: legacy type 2 and V2 (type 7) keys.
 *
 * V1 accounts use a 64-byte AES-256-CBC + HMAC-SHA256 user key and
 * `2.iv|ct|mac` strings. V2 accounts use an XChaCha20-Poly1305 COSE key and
 * `7.<base64 COSE_Encrypt0>` strings. In both, the token response `Key` is
 * a type 2 string under the stretched master key; it unwraps to 64 bytes
 * (V1) or a COSE_Key padded to more than 64 bytes (V2).
 *
 * Mirrors python/locke/bitwarden_crypto.py and bitwarden/sdk-internal
 * (bitwarden-crypto). Node has ChaCha20-Poly1305 but not the XChaCha
 * variant, so HChaCha20 is implemented here (draft-irtf-cfrg-xchacha-03).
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
export const COSE_ALG_XCHACHA20_POLY1305 = -70000;
export const CONTENT_TYPE_PADDED_UTF8 = "application/x.bitwarden.utf8-padded";
export const CONTENT_TYPE_LEGACY_KEY = "application/x.bitwarden.legacy-key";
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

export type SymmetricKey = LegacyKey | XChaCha20Poly1305Key;

export function legacyKey(encKey: Buffer, macKey: Buffer): LegacyKey {
  return { kind: "legacy", encKey, macKey };
}

export function xchachaKey(key: Buffer, keyId: Buffer): XChaCha20Poly1305Key {
  return { kind: "xchacha20poly1305", key, keyId };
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
  } else if (major === 7 && info >= 20 && info <= 22) {
    return [info === 20 ? false : info === 21 ? true : null, pos];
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
  if (alg !== COSE_ALG_XCHACHA20_POLY1305) {
    throw new UnsupportedEncryptionError(`unsupported COSE key algorithm ${String(alg)}`);
  }
  if (k.length !== 32 || !Buffer.isBuffer(kid) || kid.length !== 16) {
    throw new Error("invalid XChaCha20-Poly1305 COSE key");
  }
  return xchachaKey(k, kid);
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
      [KEY_ALG, COSE_ALG_XCHACHA20_POLY1305],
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

/** Decrypt a COSE_Encrypt0 message; returns plaintext and content type. */
export function decryptCoseEncrypt0(
  data: Buffer,
  key: XChaCha20Poly1305Key,
): { plaintext: Buffer; contentType: CborValue } {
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
  if (alg !== COSE_ALG_XCHACHA20_POLY1305) {
    throw new UnsupportedEncryptionError(`unsupported COSE algorithm ${String(alg)}`);
  }
  const kid = prot.get(HDR_KID);
  if (!Buffer.isBuffer(kid) || !kid.equals(key.keyId)) {
    throw new Error("COSE key id does not match the key");
  }
  const contentType = prot.get(HDR_CONTENT_TYPE);
  if (contentType === undefined) throw new Error("COSE_Encrypt0 has no content type");
  const nonce = unprot.get(HDR_IV);
  if (!Buffer.isBuffer(nonce) || nonce.length !== 24) {
    throw new Error("COSE_Encrypt0 has no 24-byte nonce");
  }
  let plaintext = xchacha20poly1305Decrypt(key.key, nonce, ciphertext, encStructure(protectedBytes));
  if (contentType === CONTENT_TYPE_PADDED_UTF8) plaintext = unpad(plaintext);
  return { plaintext, contentType };
}

/** Build a COSE_Encrypt0 message; `plaintext` must already be padded. */
export function encryptCoseEncrypt0(
  plaintext: Buffer,
  key: XChaCha20Poly1305Key,
  contentType: CborValue,
): Buffer {
  const protectedBytes = cborEncode(
    new Map<CborValue, CborValue>([
      [HDR_ALG, COSE_ALG_XCHACHA20_POLY1305],
      [HDR_CONTENT_TYPE, contentType],
      [HDR_KID, key.keyId],
    ]),
  );
  const nonce = randomBytes(24);
  const ciphertext = xchacha20poly1305Encrypt(key.key, nonce, plaintext, encStructure(protectedBytes));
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
    if (key.kind !== "xchacha20poly1305") {
      throw new UnsupportedEncryptionError("type 7 data with a legacy key is not supported");
    }
    return decryptCoseEncrypt0(Buffer.from(body(encString), "base64"), key).plaintext;
  }
  throw new UnsupportedEncryptionError(`unsupported encryption type ${kind}`);
}

/** Unwrap a key (user key, cipher item key) protected by `wrappingKey`. */
export function decryptKey(encString: string, wrappingKey: SymmetricKey): SymmetricKey {
  if (encType(encString) === ENC_TYPE_COSE_ENCRYPT0) {
    if (wrappingKey.kind !== "xchacha20poly1305") {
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
