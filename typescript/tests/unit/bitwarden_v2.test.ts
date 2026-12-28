import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as bwc from "../../src/bitwarden_crypto.js";
import {
  VaultClient,
  decryptSymmetricKey,
  decryptUserKey,
  makeMasterKey,
} from "../../src/vault.js";

/* eslint-disable @typescript-eslint/no-explicit-any */
const vectors: any = JSON.parse(
  readFileSync(
    fileURLToPath(new URL("../../../test-vectors/bitwarden-v2.json", import.meta.url)),
    "utf8",
  ),
);
const account = vectors.account;
const hex = (s: string) => Buffer.from(s, "hex");
const userKey = () => bwc.xchachaKey(hex(account.user_key), hex(account.user_key_id));

describe("Bitwarden V2 crypto (shared test vectors)", () => {
  it("HChaCha20 matches the draft vector", () => {
    const v = vectors.hchacha20;
    expect(bwc.hchacha20(hex(v.key), hex(v.nonce)).toString("hex")).toBe(v.subkey);
  });

  it("XChaCha20-Poly1305 matches the draft vector", () => {
    const v = vectors.xchacha20poly1305;
    const ct = bwc.xchacha20poly1305Encrypt(hex(v.key), hex(v.nonce), hex(v.plaintext), hex(v.aad));
    expect(ct.toString("hex")).toBe(v.ciphertext_and_tag);
    expect(
      bwc.xchacha20poly1305Decrypt(hex(v.key), hex(v.nonce), ct, hex(v.aad)).toString("hex"),
    ).toBe(v.plaintext);
  });

  it("decrypts the sdk-internal COSE_Encrypt0 vector", () => {
    const v = vectors.sdk_cose_encrypt0;
    const out = bwc.decryptCoseEncrypt0(hex(v.message), bwc.xchachaKey(hex(v.key), hex(v.key_id)));
    expect(out.plaintext.toString("utf8")).toBe(v.plaintext);
    expect(out.contentType).toBe(bwc.COAP_OCTET_STREAM);
  });

  it("rejects a wrong key id and tampered ciphertext", () => {
    const v = vectors.sdk_cose_encrypt0;
    expect(() =>
      bwc.decryptCoseEncrypt0(hex(v.message), bwc.xchachaKey(hex(v.key), Buffer.alloc(16, 1))),
    ).toThrow(/key id/);
    const tampered = hex(v.message);
    tampered[tampered.length - 1] ^= 1;
    expect(() =>
      bwc.decryptCoseEncrypt0(tampered, bwc.xchachaKey(hex(v.key), hex(v.key_id))),
    ).toThrow();
  });

  it("parses the sdk padded key and re-encodes it byte-exact", () => {
    const v = vectors.sdk_padded_xchacha_key;
    const key = bwc.parseKeyBytes(Buffer.from(v.b64, "base64"));
    expect(key.kind).toBe("xchacha20poly1305");
    if (key.kind !== "xchacha20poly1305") return;
    expect(key.keyId.toString("hex")).toBe(v.key_id);
    expect(key.key.toString("hex")).toBe(v.key);
    expect(bwc.encodeKeyBytes(key).toString("base64")).toBe(v.b64);
  });

  it("unwraps the V2 user key from the token Key field", () => {
    const mk = makeMasterKey(account.password, account.email, account.kdf_iterations);
    expect(decryptUserKey(account.Key, mk)).toEqual(userKey());
    expect(() => decryptSymmetricKey(account.Key, mk)).toThrow();
  });

  it("decrypts V2 fields and item keys", () => {
    for (const field of account.fields) {
      expect(bwc.decrypt(field.enc, userKey()).toString("utf8")).toBe(field.plaintext);
    }
    const cose = account.item_key_cose;
    const item = bwc.decryptKey(cose.enc, userKey());
    expect(item).toEqual(bwc.xchachaKey(hex(cose.key), hex(cose.key_id)));
    expect(bwc.decrypt(cose.field, item).toString("utf8")).toBe(cose.plaintext);

    const legacy = account.item_key_legacy;
    const legacyItem = bwc.decryptKey(legacy.enc, userKey());
    expect(legacyItem).toEqual(bwc.legacyKey(hex(legacy.enc_key), hex(legacy.mac_key)));
    expect(bwc.decrypt(legacy.field, legacyItem).toString("utf8")).toBe(legacy.plaintext);
  });

  it.each(["", "a", "x".repeat(31), "x".repeat(32), "pässwörd ✓".repeat(20)])(
    "round-trips and pads %j",
    (text) => {
      const enc = bwc.encryptText(text, userKey());
      expect(enc.startsWith("7.")).toBe(true);
      expect(bwc.decrypt(enc, userKey()).toString("utf8")).toBe(text);
      const message = bwc.cborDecode(Buffer.from(enc.slice(2), "base64")) as any[];
      const ct = message[2] as Buffer;
      expect(ct.length).toBe(32 * (1 + Math.floor(Buffer.byteLength(text) / 32)) + 16);
    },
  );

  it("type 7 with a legacy key is unsupported", () => {
    expect(() =>
      bwc.decrypt(account.fields[0].enc, bwc.legacyKey(Buffer.alloc(32), Buffer.alloc(32))),
    ).toThrow(bwc.UnsupportedEncryptionError);
  });
});

describe("VaultClient with a V2 account", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads and writes type 7 data", async () => {
    const uk = userKey();
    const itemKey = bwc.decryptKey(account.item_key_cose.enc, uk);
    const sync = {
      ciphers: [
        {
          id: "c1",
          name: bwc.encryptText("proj/prod/api_key", uk),
          login: { password: bwc.encryptText("v2-secret", uk) },
        },
        {
          id: "c2",
          key: account.item_key_cose.enc,
          name: bwc.encryptText("proj/prod/item", itemKey),
          login: { password: account.item_key_cose.field },
        },
      ],
      folders: [{ id: "f1", name: bwc.encryptText("proj/prod", uk) }],
    };
    let written: any = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/api/sync")) return new Response(JSON.stringify(sync));
        written = JSON.parse(String(init?.body));
        return new Response("{}");
      }),
    );

    const client = new VaultClient("https://vault.example", "token", uk);
    expect(await client.getSecret("proj/prod/api_key")).toBe("v2-secret");
    expect(await client.getSecret("proj/prod/item")).toBe(account.item_key_cose.plaintext);

    expect(await client.setSecret("proj/prod/new", "fresh")).toBe("created");
    expect(written.login.password.startsWith("7.")).toBe(true);
    expect(bwc.decrypt(written.login.password, uk).toString("utf8")).toBe("fresh");
    expect(bwc.decrypt(written.name, uk).toString("utf8")).toBe("proj/prod/new");
  });
});

const xaes = vectors.account_xaes;
const xaesUserKey = () => bwc.xaesKey(hex(xaes.user_key), hex(xaes.user_key_id));

describe("Bitwarden V2 crypto: XAES-256-GCM and sealed blobs", () => {
  it.each(vectors.xaes256gcm_c2sp as any[])("XAES-256-GCM matches the C2SP vector", (v) => {
    const ct = bwc.xaes256gcmEncrypt(hex(v.key), hex(v.nonce), hex(v.plaintext), hex(v.aad));
    expect(ct.toString("hex")).toBe(v.ciphertext_and_tag);
    expect(bwc.xaes256gcmDecrypt(hex(v.key), hex(v.nonce), ct, hex(v.aad)).toString("hex")).toBe(
      v.plaintext,
    );
    expect(() => bwc.xaes256gcmDecrypt(hex(v.key), hex(v.nonce), ct, Buffer.from("x"))).toThrow();
  });

  it("opens the sdk-internal sealed cipher blob vector", () => {
    const v = vectors.sdk_sealed_cipher_blob;
    const wrappingKey = bwc.parseKeyBytes(Buffer.from(v.wrapping_key_b64, "base64"));
    expect(bwc.isCipherBlob(v.data)).toBe(true);
    const content = bwc.openCipherBlob(v.data, wrappingKey);
    expect(content.name).toBe(v.name);
    expect(content.notes).toBe(v.notes);
    expect(content.typeData?.type).toBe(v.type);
  });

  it("unwraps the XAES user key, fields, folder and item key", async () => {
    const masterKey = makeMasterKey(xaes.password, xaes.email, xaes.kdf_iterations);
    expect(decryptUserKey(xaes.Key, masterKey)).toEqual(xaesUserKey());
    const uk = xaesUserKey();
    expect(bwc.decrypt(xaes.field.enc, uk).toString("utf8")).toBe(xaes.field.plaintext);
    expect(bwc.decrypt(xaes.folder.enc, uk).toString("utf8")).toBe(xaes.folder.plaintext);
    expect(bwc.decryptKey(xaes.item_key_enc, uk)).toEqual(
      bwc.legacyKey(hex(xaes.item_enc_key), hex(xaes.item_mac_key)),
    );
  });

  it.each(["blob_login", "blob_note"])("opens the generated %s", (name) => {
    const v = xaes[name];
    const item = bwc.decryptKey(xaes.item_key_enc, xaesUserKey());
    const content = bwc.openCipherBlob(v.data, item);
    expect(content.name).toBe(v.name);
    expect(content.notes ?? null).toBe(v.notes);
    expect(content.typeData?.username ?? null).toBe(v.username);
    expect(content.typeData?.password ?? null).toBe(v.password);
    expect(content.typeData?.uris?.[0]?.uri ?? null).toBe(v.uri);
  });

  it("rejects a wrong key, tampering, an unknown format and a foreign namespace", () => {
    const v = xaes.blob_login;
    const item = bwc.decryptKey(xaes.item_key_enc, xaesUserKey());
    expect(() =>
      bwc.openCipherBlob(v.data, bwc.legacyKey(Buffer.alloc(32, 1), Buffer.alloc(32, 2))),
    ).toThrow();
    const sealed = JSON.parse(v.data);
    const raw = Buffer.from(sealed.envelope, "base64");
    raw[raw.length - 1] ^= 1;
    expect(() => bwc.openCipherBlob(JSON.stringify({ ...sealed, envelope: raw.toString("base64") }), item)).toThrow();
    expect(() => bwc.openCipherBlob(JSON.stringify({ ...sealed, format_version: 2 }), item)).toThrow(
      bwc.UnsupportedEncryptionError,
    );
    const cek = bwc.aesGcmKey(Buffer.alloc(32, 7), Buffer.alloc(16, 8));
    const foreign = bwc.sealDataEnvelope(bwc.jsToCbor({ version: "1" }), cek, 99);
    expect(() => bwc.openDataEnvelope(foreign, cek, bwc.DATA_ENVELOPE_VAULT_ITEM)).toThrow(/namespace/);
  });

  it("requires the COSE algorithm to match the key", () => {
    const enc = bwc.encryptText("x", bwc.xchachaKey(Buffer.alloc(32, 1), Buffer.alloc(16, 2)));
    expect(() => bwc.decrypt(enc, bwc.xaesKey(Buffer.alloc(32, 1), Buffer.alloc(16, 2)))).toThrow(
      /does not match/,
    );
  });

  it.each(["", "a", "x".repeat(32), "pässwörd ✓".repeat(20)])("round-trips XAES text %#", (text) => {
    const enc = bwc.encryptText(text, xaesUserKey());
    expect(bwc.decrypt(enc, xaesUserKey()).toString("utf8")).toBe(text);
  });

  it("decodes CBOR simple values and floats", () => {
    expect(bwc.cborDecode(Buffer.from("83f4f5f6", "hex"))).toEqual([false, true, null]);
    expect(bwc.cborDecode(Buffer.from("f93c00", "hex"))).toBe(1);
    expect(bwc.cborToJs(bwc.cborDecode(bwc.cborEncode(bwc.jsToCbor({ a: null, b: true }))))).toEqual({
      a: null,
      b: true,
    });
  });
});

describe("VaultClient with a current-client V2 account", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads XAES field-level and sealed blob ciphers", async () => {
    const uk = xaesUserKey();
    const sync = {
      ciphers: [
        { id: "c1", type: 1, name: null, login: null, key: xaes.item_key_enc, data: xaes.blob_login.data },
        { id: "c2", type: 2, name: null, login: null, key: xaes.item_key_enc, data: xaes.blob_note.data },
        {
          id: "c3",
          type: 1,
          name: bwc.encryptText("proj/prod/field", uk),
          login: { password: xaes.field.enc },
          data: '{"password":"ignored"}',
        },
      ],
      folders: [{ id: "f1", name: xaes.folder.enc }],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify(sync))),
    );
    const client = new VaultClient("https://vault.example", "token", uk);
    expect(await client.getSecret(xaes.blob_login.name)).toBe(xaes.blob_login.password);
    expect((await client.getSecretPair(xaes.blob_login.name)).username).toBe(xaes.blob_login.username);
    expect(await client.getSecret(xaes.blob_note.name)).toBe(xaes.blob_note.notes);
    expect(await client.getSecret("proj/prod/field")).toBe(xaes.field.plaintext);
  });
});
