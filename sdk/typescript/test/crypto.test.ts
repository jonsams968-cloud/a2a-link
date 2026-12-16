import assert from "node:assert/strict";
import test from "node:test";
import {
  A2aError,
  base64UrlNoPad,
  createLocalIdentity,
  decodeBase64UrlNoPad,
  ed25519GenerateKeypair,
  exportPeerBundle,
  hpkeOpen,
  hpkeSeal,
  importPeerBundle,
  sha256Jcs,
  signRecordExcluding,
  verifyRecordExcluding,
  x25519GenerateKeypair,
} from "../src/index.js";

test("Ed25519 JCS record signing and verification rejects tampered payload", () => {
  const kp = ed25519GenerateKeypair();
  const record = {
    z: 1,
    a: "signed",
    signature: { key_id: "k1", algorithm: "Ed25519", value: "" },
  };
  record.signature = signRecordExcluding(record, ["signature"], kp.privateKey, "k1");
  verifyRecordExcluding(record, record.signature, ["signature"], kp.publicKey);

  const tampered = { ...record, z: 2 };
  assert.throws(
    () => verifyRecordExcluding(tampered, record.signature, ["signature"], kp.publicKey),
    A2aError,
  );
});

test("RFC 9180 HPKE Base Mode seal/open enforces AAD authentication", () => {
  const recipient = x25519GenerateKeypair();
  const aad = Buffer.from("canonical-aad", "utf8");
  const plaintext = Buffer.from('{"hello":"a2a-link"}', "utf8");

  const sealed = hpkeSeal(recipient.publicKey, aad, plaintext);
  assert.equal(sealed.encapsulatedKey.length, 32);
  const opened = hpkeOpen(recipient.privateKey, sealed.encapsulatedKey, aad, sealed.ciphertext);
  assert.deepEqual(Buffer.from(opened), plaintext);

  assert.throws(
    () =>
      hpkeOpen(
        recipient.privateKey,
        sealed.encapsulatedKey,
        Buffer.from("tampered-aad", "utf8"),
        sealed.ciphertext,
      ),
    A2aError,
  );
});

test("importPeerBundle rejects mismatched lease.instance_public_key and harness.signing_keys", () => {
  const identity = createLocalIdentity("org-peer", "alice", "harness-a");
  const validBundle = exportPeerBundle(identity);
  const imported = importPeerBundle(JSON.stringify(validBundle));
  assert.equal(imported.bundle.org_id, "org-peer");

  const otherKey = ed25519GenerateKeypair();

  // Case 1: lease.instance_public_key does not match top-level instance_public_key
  const mismatchedLease = structuredClone(validBundle);
  mismatchedLease.lease.instance_public_key.public_key = base64UrlNoPad(otherKey.publicKey);
  mismatchedLease.lease.harness_signature = signRecordExcluding(
    mismatchedLease.lease as unknown as Record<string, unknown>,
    ["harness_signature"],
    identity.instancePrivateKey,
    identity.instanceKeyId,
  );
  assert.throws(
    () => importPeerBundle(JSON.stringify(mismatchedLease)),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_OWNERSHIP_CHAIN_INVALID" &&
      err.message.includes("lease.instance_public_key"),
  );

  const resignHarness = (bundle: typeof validBundle) => {
    const stmt: Record<string, unknown> = { ...(bundle.harness as unknown as Record<string, unknown>) };
    delete stmt.owner_attestation;
    delete stmt.record_signature;
    bundle.harness.owner_attestation.statement_hash = sha256Jcs(stmt);
    bundle.harness.owner_attestation.signature = signRecordExcluding(
      bundle.harness.owner_attestation as unknown as Record<string, unknown>,
      ["signature"],
      identity.humanPrivateKey,
      identity.humanKeyId,
    );
  };

  // Case 2: harness.signing_keys does not match top-level instance_public_key
  const mismatchedHarnessKey = structuredClone(validBundle);
  mismatchedHarnessKey.harness.signing_keys[0]!.public_key = base64UrlNoPad(otherKey.publicKey);
  resignHarness(mismatchedHarnessKey);
  assert.throws(
    () => importPeerBundle(JSON.stringify(mismatchedHarnessKey)),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_OWNERSHIP_CHAIN_INVALID" &&
      err.message.includes("harness.signing_keys"),
  );

  // Case 3: harness.signing_keys missing entry for lease.harness_signature.key_id
  const missingHarnessKey = structuredClone(validBundle);
  missingHarnessKey.harness.signing_keys = [];
  resignHarness(missingHarnessKey);
  assert.throws(
    () => importPeerBundle(JSON.stringify(missingHarnessKey)),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_OWNERSHIP_CHAIN_INVALID" &&
      err.message.includes("harness.signing_keys"),
  );
});

test("decodeBase64UrlNoPad rejects len % 4 === 1 and non-canonical trailing bits", () => {
  assert.deepEqual(decodeBase64UrlNoPad(""), new Uint8Array(0));
  assert.deepEqual(decodeBase64UrlNoPad("AA"), new Uint8Array([0]));
  assert.deepEqual(decodeBase64UrlNoPad("AAA"), new Uint8Array([0, 0]));

  for (const bad of ["A", "AAAAA", "AB", "AAB"]) {
    assert.throws(
      () => decodeBase64UrlNoPad(bad),
      (err: unknown) => err instanceof A2aError && err.code === "ENV_PAYLOAD_INVALID",
    );
  }
});
