import assert from "node:assert/strict";
import test from "node:test";
import {
  A2aError,
  ed25519GenerateKeypair,
  hpkeOpen,
  hpkeSeal,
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
