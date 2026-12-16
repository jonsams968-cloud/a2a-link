import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { A2aError } from "./errors.js";
import { base64UrlNoPad, decodeBase64UrlNoPad, jcsBytes, sha256Jcs } from "./json.js";
import type { EndpointRef, IdentityChain, Signature } from "./types.js";

export const HPKE_INFO = new TextEncoder().encode("a2a-link/v0.2");
export const HPKE_AAD_DOMAIN = "a2a-hpke-aad/v0.2";
export const HPKE_SUITE = "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305";

// ASN.1 DER wrappers for raw 32-byte Ed25519 & X25519 keys in Node crypto.
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

// RFC 9180 suite identifiers:
// KEM_ID = 0x0020 (X25519, HKDF-SHA256)
// KDF_ID = 0x0001 (HKDF-SHA256)
// AEAD_ID = 0x0003 (ChaCha20Poly1305)
const HPKE_V1 = Buffer.from("HPKE-v1", "ascii");
const KEM_SUITE_ID = Buffer.concat([Buffer.from("KEM", "ascii"), u16be(0x0020)]);
const HPKE_SUITE_ID = Buffer.concat([
  Buffer.from("HPKE", "ascii"),
  u16be(0x0020),
  u16be(0x0001),
  u16be(0x0003),
]);
const HASH_LEN = 32;
const AEAD_KEY_LEN = 32;
const AEAD_NONCE_LEN = 12;
const AEAD_TAG_LEN = 16;

function u16be(n: number): Buffer {
  const buf = Buffer.allocUnsafe(2);
  buf.writeUInt16BE(n, 0);
  return buf;
}

export function hexEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function hexDecode(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "invalid hex encoding");
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function ed25519PrivateKeyFromRaw(seed: Uint8Array): KeyObject {
  if (seed.length !== 32) {
    throw new A2aError("ENV_INVALID_SIGNATURE", "Ed25519 seed must be 32 bytes");
  }
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

function ed25519PublicKeyFromRaw(pub: Uint8Array): KeyObject {
  if (pub.length !== 32) {
    throw new A2aError("ENV_INVALID_SIGNATURE", "Ed25519 public key must be 32 bytes");
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
    format: "der",
    type: "spki",
  });
}

function x25519PrivateKeyFromRaw(priv: Uint8Array): KeyObject {
  if (priv.length !== 32) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "X25519 private key must be 32 bytes");
  }
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, priv]),
    format: "der",
    type: "pkcs8",
  });
}

function x25519PublicKeyFromRaw(pub: Uint8Array): KeyObject {
  if (pub.length !== 32) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "X25519 public key must be 32 bytes");
  }
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, pub]),
    format: "der",
    type: "spki",
  });
}

function exportRawPublicKey(key: KeyObject): Uint8Array {
  const der = key.export({ format: "der", type: "spki" });
  return new Uint8Array(der.subarray(der.length - 32));
}

function exportRawPrivateKey(key: KeyObject): Uint8Array {
  const der = key.export({ format: "der", type: "pkcs8" });
  return new Uint8Array(der.subarray(der.length - 32));
}

export interface Ed25519KeyPair {
  privateKey: Uint8Array; // 32-byte seed
  publicKey: Uint8Array; // 32-byte verifying key
}

export function ed25519GenerateKeypair(): Ed25519KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKey: exportRawPrivateKey(privateKey),
    publicKey: exportRawPublicKey(publicKey),
  };
}

export function ed25519SignBytes(privateSeed: Uint8Array, message: Uint8Array): Uint8Array {
  const key = ed25519PrivateKeyFromRaw(privateSeed);
  return new Uint8Array(cryptoSign(null, message, key));
}

export function ed25519VerifyBytes(
  publicKeyBytes: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (signature.length !== 64) {
    return false;
  }
  const key = ed25519PublicKeyFromRaw(publicKeyBytes);
  return cryptoVerify(null, message, key, signature);
}

export function signJcs(privateSeed: Uint8Array, value: unknown): Uint8Array {
  return ed25519SignBytes(privateSeed, jcsBytes(value));
}

export function verifyJcs(
  publicKeyBytes: Uint8Array,
  value: unknown,
  signature: Uint8Array,
): boolean {
  return ed25519VerifyBytes(publicKeyBytes, jcsBytes(value), signature);
}

export function signRecordExcluding(
  record: Record<string, unknown>,
  excludedFields: readonly string[],
  privateSeed: Uint8Array,
  keyId: string,
): Signature {
  const copy: Record<string, unknown> = { ...record };
  for (const field of excludedFields) {
    delete copy[field];
  }
  const sig = signJcs(privateSeed, copy);
  return {
    key_id: keyId,
    algorithm: "Ed25519",
    value: base64UrlNoPad(sig),
  };
}

export function verifyRecordExcluding(
  record: Record<string, unknown>,
  signature: Signature,
  excludedFields: readonly string[],
  publicKeyBytes: Uint8Array,
): void {
  if (signature.algorithm !== "Ed25519") {
    throw new A2aError("ENV_INVALID_SIGNATURE", `unsupported algorithm ${signature.algorithm}`);
  }
  const sigBytes = decodeBase64UrlNoPad(signature.value);
  const copy: Record<string, unknown> = { ...record };
  for (const field of excludedFields) {
    delete copy[field];
  }
  if (!verifyJcs(publicKeyBytes, copy, sigBytes)) {
    throw new A2aError("ENV_INVALID_SIGNATURE", "Ed25519 JCS signature verification failed");
  }
}

export interface HpkeKeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

export interface HpkeSealed {
  encapsulatedKey: Uint8Array;
  ciphertext: Uint8Array;
}

export interface HpkeAad {
  aad_domain: string;
  network_id: string;
  constitution_hash: string;
  message_id: string;
  sender: IdentityChain;
  recipient: EndpointRef;
  plaintext_hash: string;
}

export function hpkeAadBytes(aad: HpkeAad): Uint8Array {
  if (aad.aad_domain !== HPKE_AAD_DOMAIN) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "unsupported HPKE AAD domain");
  }
  return jcsBytes(aad);
}

export function hpkeAadHash(aad: HpkeAad): string {
  return sha256Jcs(aad);
}

export function x25519GenerateKeypair(): HpkeKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  return {
    privateKey: exportRawPrivateKey(privateKey),
    publicKey: exportRawPublicKey(publicKey),
  };
}

function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  const actualSalt = salt.length === 0 ? Buffer.alloc(HASH_LEN, 0) : salt;
  return new Uint8Array(createHmac("sha256", actualSalt).update(ikm).digest());
}

function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const out = Buffer.allocUnsafe(length);
  let offset = 0;
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (offset < length) {
    const hmac = createHmac("sha256", prk);
    hmac.update(prev);
    hmac.update(info);
    hmac.update(Buffer.from([counter]));
    prev = hmac.digest();
    const take = Math.min(prev.length, length - offset);
    prev.copy(out, offset, 0, take);
    offset += take;
    counter += 1;
  }
  return new Uint8Array(out);
}

function labeledExtract(
  suiteId: Uint8Array,
  salt: Uint8Array,
  label: string,
  ikm: Uint8Array,
): Uint8Array {
  const labeledIkm = Buffer.concat([HPKE_V1, suiteId, Buffer.from(label, "ascii"), ikm]);
  return hkdfExtract(salt, labeledIkm);
}

function labeledExpand(
  suiteId: Uint8Array,
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const labeledInfo = Buffer.concat([
    u16be(length),
    HPKE_V1,
    suiteId,
    Buffer.from(label, "ascii"),
    info,
  ]);
  return hkdfExpand(prk, labeledInfo, length);
}

function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array): Uint8Array {
  const eaePrk = labeledExtract(KEM_SUITE_ID, new Uint8Array(0), "eae_prk", dh);
  return labeledExpand(KEM_SUITE_ID, eaePrk, "shared_secret", kemContext, HASH_LEN);
}

function keyScheduleBase(
  sharedSecret: Uint8Array,
  info: Uint8Array,
): { key: Uint8Array; baseNonce: Uint8Array } {
  const empty = new Uint8Array(0);
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, empty, "psk_id_hash", empty);
  const infoHash = labeledExtract(HPKE_SUITE_ID, empty, "info_hash", info);
  const keyScheduleContext = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", empty);
  const key = labeledExpand(HPKE_SUITE_ID, secret, "key", keyScheduleContext, AEAD_KEY_LEN);
  const baseNonce = labeledExpand(
    HPKE_SUITE_ID,
    secret,
    "base_nonce",
    keyScheduleContext,
    AEAD_NONCE_LEN,
  );
  return { key, baseNonce };
}

/**
 * RFC 9180 HPKE Base Mode single-shot seal
 * (`DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305`).
 */
export function hpkeSeal(
  recipientPublicKey: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
  info: Uint8Array = HPKE_INFO,
): HpkeSealed {
  const pkR = x25519PublicKeyFromRaw(recipientPublicKey);
  const eph = generateKeyPairSync("x25519");
  const enc = exportRawPublicKey(eph.publicKey);
  const dh = new Uint8Array(diffieHellman({ privateKey: eph.privateKey, publicKey: pkR }));
  const kemContext = Buffer.concat([enc, recipientPublicKey]);
  const sharedSecret = extractAndExpand(dh, kemContext);
  const { key, baseNonce } = keyScheduleBase(sharedSecret, info);

  const cipher = createCipheriv("chacha20-poly1305", key, baseNonce, {
    authTagLength: AEAD_TAG_LEN,
  });
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    encapsulatedKey: enc,
    ciphertext: new Uint8Array(Buffer.concat([encrypted, tag])),
  };
}

/**
 * RFC 9180 HPKE Base Mode single-shot open
 * (`DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305`).
 */
export function hpkeOpen(
  recipientPrivateKey: Uint8Array,
  encapsulatedKey: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
  info: Uint8Array = HPKE_INFO,
): Uint8Array {
  if (ciphertext.length < AEAD_TAG_LEN) {
    throw new A2aError("ENV_PAYLOAD_INVALID", "HPKE ciphertext shorter than authentication tag");
  }
  const skR = x25519PrivateKeyFromRaw(recipientPrivateKey);
  const pkR = exportRawPublicKey(createPublicKey(skR));
  const pkE = x25519PublicKeyFromRaw(encapsulatedKey);
  const dh = new Uint8Array(diffieHellman({ privateKey: skR, publicKey: pkE }));
  const kemContext = Buffer.concat([encapsulatedKey, pkR]);
  const sharedSecret = extractAndExpand(dh, kemContext);
  const { key, baseNonce } = keyScheduleBase(sharedSecret, info);

  const body = ciphertext.subarray(0, ciphertext.length - AEAD_TAG_LEN);
  const tag = ciphertext.subarray(ciphertext.length - AEAD_TAG_LEN);
  try {
    const decipher = createDecipheriv("chacha20-poly1305", key, baseNonce, {
      authTagLength: AEAD_TAG_LEN,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return new Uint8Array(Buffer.concat([decipher.update(body), decipher.final()]));
  } catch {
    throw new A2aError("ENV_PAYLOAD_INVALID", "HPKE AEAD authentication failed");
  }
}
