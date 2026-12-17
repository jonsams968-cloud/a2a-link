import assert from "node:assert/strict";
import test from "node:test";
import {
  A2aError,
  assertPeerContinuity,
  base64UrlNoPad,
  buildRelayRegistrationProof,
  createLocalIdentity,
  decodeBase64UrlNoPad,
  ed25519VerifyBytes,
  exportPeerBundle,
  hexEncode,
  importPeerBundle,
  relayRegisterMessage,
  sha256Jcs,
  signRecordExcluding,
  type KeyRotation,
  type LocalNodeIdentity,
  type PeerBundle,
  type VerifiedPeer,
} from "../src/index.js";

const OLD_NOW = "2026-12-17T00:00:00Z";
const NEW_NOW = "2026-12-17T00:05:00Z";
const EXCLUDED = ["old_key_signature", "new_key_signature", "recovery_attestations"] as const;
const NEW_KEY_ID = "org-peer-root-2";

function resignHarness(bundle: PeerBundle, identity: LocalNodeIdentity): void {
  bundle.harness.valid_from = NEW_NOW;
  const statement: Record<string, unknown> = {
    ...(bundle.harness as unknown as Record<string, unknown>),
  };
  delete statement.owner_attestation;
  delete statement.record_signature;
  bundle.harness.owner_attestation.statement_hash = sha256Jcs(statement);
  bundle.harness.owner_attestation.signature = signRecordExcluding(
    bundle.harness.owner_attestation as unknown as Record<string, unknown>,
    ["signature"],
    identity.humanPrivateKey,
    identity.humanKeyId,
  );
}

function makeRotation(
  oldIdentity: LocalNodeIdentity,
  newIdentity: LocalNodeIdentity,
  overrides: Partial<KeyRotation> = {},
): KeyRotation {
  const rotation: KeyRotation = {
    record_type: "KeyRotation",
    harness_id: "harness-a",
    old_key_id: oldIdentity.orgKeyId,
    new_key: {
      key_id: NEW_KEY_ID,
      algorithm: "Ed25519",
      public_key: base64UrlNoPad(newIdentity.orgPublicKey),
      status: "active",
    },
    new_epoch: 2,
    valid_from: NEW_NOW,
    reason: "routine",
    old_key_signature: null,
    new_key_signature: { key_id: NEW_KEY_ID, algorithm: "Ed25519", value: "" },
    recovery_attestations: [],
    ...overrides,
  };
  rotation.new_key_signature = signRecordExcluding(
    rotation as unknown as Record<string, unknown>,
    EXCLUDED,
    newIdentity.orgPrivateKey,
    NEW_KEY_ID,
  );
  if (overrides.old_key_signature === undefined) {
    rotation.old_key_signature = signRecordExcluding(
      rotation as unknown as Record<string, unknown>,
      EXCLUDED,
      oldIdentity.orgPrivateKey,
      oldIdentity.orgKeyId,
    );
  }
  return rotation;
}

function makePeerPair(
  rotationOverrides: (
    oldIdentity: LocalNodeIdentity,
    newIdentity: LocalNodeIdentity,
  ) => KeyRotation = (oldIdentity, newIdentity) => makeRotation(oldIdentity, newIdentity),
): { previous: VerifiedPeer; incoming: VerifiedPeer } {
  const oldIdentity = createLocalIdentity("org-peer", "alice", "harness-a", OLD_NOW);
  const newIdentity = createLocalIdentity("org-peer", "alice", "harness-a", NEW_NOW);
  const previous = importPeerBundle(JSON.stringify(exportPeerBundle(oldIdentity, OLD_NOW)));
  const incomingBundle = exportPeerBundle(newIdentity, NEW_NOW);
  incomingBundle.harness.key_epoch = 2;
  incomingBundle.org_key_id = NEW_KEY_ID;
  resignHarness(incomingBundle, newIdentity);
  incomingBundle.key_rotations = [rotationOverrides(oldIdentity, newIdentity)];
  return { previous, incoming: importPeerBundle(JSON.stringify(incomingBundle)) };
}

test("assertPeerContinuity accepts a signed KeyRotation chain and reports termination mismatches", () => {
  const { previous, incoming } = makePeerPair();
  assert.doesNotThrow(() => assertPeerContinuity(previous, incoming));

  const wrongKeyId: VerifiedPeer = {
    ...incoming,
    bundle: { ...incoming.bundle, org_key_id: "org-peer-root-unknown" },
  };
  assert.throws(
    () => assertPeerContinuity(previous, wrongKeyId),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_ROTATION_INVALID" &&
      err.message.includes("does not terminate"),
  );

  const wrongEpoch: VerifiedPeer = {
    ...incoming,
    bundle: {
      ...incoming.bundle,
      harness: { ...incoming.bundle.harness, key_epoch: 3 },
    },
  };
  assert.throws(
    () => assertPeerContinuity(previous, wrongEpoch),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_ROTATION_INVALID" &&
      err.message.includes("does not terminate"),
  );
});

test("assertPeerContinuity rejects non-monotonic valid_from and mismatched old_key_id", () => {
  const regressed = makePeerPair((oldIdentity, newIdentity) =>
    makeRotation(oldIdentity, newIdentity, { valid_from: "2026-12-16T23:59:59Z" }),
  );
  assert.throws(
    () => assertPeerContinuity(regressed.previous, regressed.incoming),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_ROTATION_INVALID" &&
      err.message.includes("not monotonic"),
  );

  const wrongOldKey = makePeerPair((oldIdentity, newIdentity) =>
    makeRotation(oldIdentity, newIdentity, { old_key_id: "org-peer-root-other" }),
  );
  assert.throws(
    () => assertPeerContinuity(wrongOldKey.previous, wrongOldKey.incoming),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_ROTATION_INVALID" &&
      err.message.includes("old_key_id"),
  );
});

test("assertPeerContinuity validates recovery attestation key_id binding", () => {
  const recovery = makePeerPair((oldIdentity, newIdentity) => {
    const rotation = makeRotation(oldIdentity, newIdentity, {
      reason: "recovery",
      old_key_signature: null,
    });
    rotation.recovery_attestations = [
      { key_id: oldIdentity.orgKeyId, algorithm: "Ed25519", value: "" },
      { key_id: NEW_KEY_ID, algorithm: "Ed25519", value: "" },
    ];
    return rotation;
  });
  assert.throws(
    () => assertPeerContinuity(recovery.previous, recovery.incoming),
    (err: unknown) => err instanceof A2aError && err.code === "ID_ROTATION_INVALID",
  );

  const validRecovery = makePeerPair((oldIdentity, newIdentity) => {
    const rotation = makeRotation(oldIdentity, newIdentity, {
      reason: "recovery",
      old_key_signature: null,
    });
    rotation.recovery_attestations = [
      signRecordExcluding(
        rotation as unknown as Record<string, unknown>,
        EXCLUDED,
        oldIdentity.orgPrivateKey,
        oldIdentity.orgKeyId,
      ),
      signRecordExcluding(
        rotation as unknown as Record<string, unknown>,
        EXCLUDED,
        newIdentity.orgPrivateKey,
        NEW_KEY_ID,
      ),
    ];
    return rotation;
  });
  assert.doesNotThrow(() => assertPeerContinuity(validRecovery.previous, validRecovery.incoming));

  const unauthorized = makePeerPair((oldIdentity, newIdentity) => {
    const rotation = makeRotation(oldIdentity, newIdentity, {
      reason: "recovery",
      old_key_signature: null,
    });
    rotation.recovery_attestations = [
      { key_id: "rogue-key-1", algorithm: "Ed25519", value: "" },
      { key_id: "rogue-key-2", algorithm: "Ed25519", value: "" },
    ];
    return rotation;
  });
  assert.throws(
    () => assertPeerContinuity(unauthorized.previous, unauthorized.incoming),
    (err: unknown) =>
      err instanceof A2aError &&
      err.code === "ID_ROTATION_INVALID" &&
      err.message.includes("not authorized"),
  );
});

test("relay registration proof uses the Rust-compatible domain-separated message", () => {
  const identity = createLocalIdentity("org-relay", "alice", "harness-a", OLD_NOW);
  const nonce = "nonce-0123456789abcdef";
  const message = relayRegisterMessage(identity.orgId, nonce);
  assert.equal(message, `a2a-relay-register-v1\n${identity.orgId}\n${nonce}\n`);

  const proof = buildRelayRegistrationProof(identity, nonce);
  assert.equal(proof.type, "register-proof");
  assert.equal(proof.org_id, identity.orgId);
  assert.equal(proof.nonce, nonce);
  assert.equal(proof.key_id, identity.orgKeyId);
  assert.equal(proof.org_public_key, hexEncode(identity.orgPublicKey));
  const signature = decodeBase64UrlNoPad(proof.signature);
  assert.equal(signature.length, 64);
  assert.equal(
    ed25519VerifyBytes(identity.orgPublicKey, new TextEncoder().encode(message), signature),
    true,
  );
  assert.equal(
    ed25519VerifyBytes(
      identity.orgPublicKey,
      new TextEncoder().encode(relayRegisterMessage(identity.orgId, `${nonce}-tampered`)),
      signature,
    ),
    false,
  );
  const other = createLocalIdentity("org-other", "bob", "harness-b", OLD_NOW);
  assert.equal(
    ed25519VerifyBytes(other.orgPublicKey, new TextEncoder().encode(message), signature),
    false,
  );
});
