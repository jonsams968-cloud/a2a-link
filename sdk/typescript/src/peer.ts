import {
  ed25519GenerateKeypair,
  hexDecode,
  hexEncode,
  signRecordExcluding,
  verifyRecordExcluding,
  x25519GenerateKeypair,
} from "./crypto.js";
import { A2aError } from "./errors.js";
import { base64UrlNoPad, decodeBase64UrlNoPad, parseStrictIjson, sha256Jcs } from "./json.js";
import {
  SPEC_PACKAGE_VERSION,
  type CapabilityCard,
  type EndpointRef,
  type HarnessRecord,
  type IdentityChain,
  type InstanceLease,
  type PeerBundle,
  type PrincipalRecord,
} from "./types.js";

export const DEFAULT_L0_NETWORK_ID = "a2a-l0-local";
export const DEFAULT_L0_CONSTITUTION_HASH = "sha256:a2a-link-l0";

export interface LocalNodeIdentity {
  networkId: string;
  constitutionHash: string;
  orgId: string;
  principalId: string;
  harnessId: string;
  instanceId: string;
  orgKeyId: string;
  humanKeyId: string;
  instanceKeyId: string;
  orgPrivateKey: Uint8Array;
  orgPublicKey: Uint8Array;
  humanPrivateKey: Uint8Array;
  humanPublicKey: Uint8Array;
  instancePrivateKey: Uint8Array;
  instancePublicKey: Uint8Array;
  encryptionPrivateKey: Uint8Array;
  encryptionPublicKey: Uint8Array;
  principal: PrincipalRecord;
  harness: HarnessRecord;
}

export interface VerifiedPeer {
  bundle: PeerBundle;
  orgPublicKey: Uint8Array;
  humanPublicKey: Uint8Array;
  instancePublicKey: Uint8Array;
  encryptionPublicKey: Uint8Array;
}

function offsetIso(nowIso: string, deltaSeconds: number): string {
  const ms = Date.parse(nowIso);
  if (Number.isNaN(ms)) {
    throw new A2aError("ENV_PAYLOAD_INVALID", `invalid RFC3339 timestamp: ${nowIso}`);
  }
  return new Date(ms + deltaSeconds * 1000).toISOString().replace(".000Z", "Z");
}

function validateIdentifier(label: string, value: string): void {
  if (
    value.length === 0 ||
    value.length > 64 ||
    value === "." ||
    value === ".." ||
    value.includes("..") ||
    !/^[A-Za-z0-9._-]+$/.test(value)
  ) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", `invalid ${label}: ${value}`);
  }
}

export function createLocalIdentity(
  orgId: string,
  principalId: string,
  harnessId: string,
  nowIso: string = new Date().toISOString(),
  networkId: string = DEFAULT_L0_NETWORK_ID,
  constitutionHash: string = DEFAULT_L0_CONSTITUTION_HASH,
): LocalNodeIdentity {
  validateIdentifier("org", orgId);
  validateIdentifier("principal", principalId);
  validateIdentifier("harness", harnessId);

  const org = ed25519GenerateKeypair();
  const human = ed25519GenerateKeypair();
  const instance = ed25519GenerateKeypair();
  const encryption = x25519GenerateKeypair();

  const orgKeyId = `${orgId}-root`;
  const humanKeyId = `${principalId}-key`;
  const instanceKeyId = `${harnessId}-instance`;
  const instanceId = `instance-${harnessId}`;

  const principal: PrincipalRecord = {
    record_type: "PrincipalRecord",
    principal_id: principalId,
    principal_type: "human",
    org_id: orgId,
    authn: {
      issuer: "local://a2a-link-l0",
      subject: principalId,
    },
    status: "active",
    valid_from: nowIso,
    org_attestation: { key_id: orgKeyId, algorithm: "Ed25519", value: "" },
  };
  principal.org_attestation = signRecordExcluding(
    principal as unknown as Record<string, unknown>,
    ["org_attestation"],
    org.privateKey,
    orgKeyId,
  );

  const harness: HarnessRecord = {
    record_type: "HarnessRecord",
    harness_id: harnessId,
    owner_principal_id: principalId,
    org_id: orgId,
    signing_keys: [
      {
        key_id: instanceKeyId,
        algorithm: "Ed25519",
        public_key: base64UrlNoPad(instance.publicKey),
        status: "active",
      },
    ],
    encryption_keys: [
      {
        key_id: `${orgId}-encryption`,
        algorithm: "X25519",
        public_key: base64UrlNoPad(encryption.publicKey),
        status: "active",
      },
    ],
    key_epoch: 1,
    valid_from: nowIso,
    owner_attestation: {
      signer_type: "human",
      signer_id: principalId,
      oidc_issuer: null,
      oidc_subject: null,
      statement_hash: "",
      signature: { key_id: humanKeyId, algorithm: "Ed25519", value: "" },
    },
    record_signature: null,
  };
  const harnessStatement: Record<string, unknown> = { ...(harness as unknown as Record<string, unknown>) };
  delete harnessStatement.owner_attestation;
  delete harnessStatement.record_signature;
  harness.owner_attestation.statement_hash = sha256Jcs(harnessStatement);
  harness.owner_attestation.signature = signRecordExcluding(
    harness.owner_attestation as unknown as Record<string, unknown>,
    ["signature"],
    human.privateKey,
    humanKeyId,
  );

  return {
    networkId,
    constitutionHash,
    orgId,
    principalId,
    harnessId,
    instanceId,
    orgKeyId,
    humanKeyId,
    instanceKeyId,
    orgPrivateKey: org.privateKey,
    orgPublicKey: org.publicKey,
    humanPrivateKey: human.privateKey,
    humanPublicKey: human.publicKey,
    instancePrivateKey: instance.privateKey,
    instancePublicKey: instance.publicKey,
    encryptionPrivateKey: encryption.privateKey,
    encryptionPublicKey: encryption.publicKey,
    principal,
    harness,
  };
}

export function identityChainOf(identity: LocalNodeIdentity): IdentityChain {
  return {
    org_id: identity.orgId,
    principal_id: identity.principalId,
    harness_id: identity.harnessId,
    instance_id: identity.instanceId,
    key_epoch: 1,
  };
}

export function endpointRefOf(identity: LocalNodeIdentity): EndpointRef {
  return {
    org_id: identity.orgId,
    harness_id: identity.harnessId,
    instance_id: identity.instanceId,
  };
}

/**
 * Export a public-only peer bundle compatible with `a2a-node peer import`.
 * Never includes private keys.
 */
export function exportPeerBundle(
  identity: LocalNodeIdentity,
  nowIso: string = new Date().toISOString(),
  cards: CapabilityCard[] = [],
): PeerBundle {
  const issuedAt = offsetIso(nowIso, -60);
  const expiresAt = offsetIso(nowIso, 24 * 60 * 60);
  const lease: InstanceLease = {
    record_type: "InstanceLease",
    instance_id: identity.instanceId,
    harness_id: identity.harnessId,
    device_public_key_hash: `sha256:${identity.instanceId}`,
    instance_public_key: {
      key_id: identity.instanceKeyId,
      algorithm: "Ed25519",
      public_key: base64UrlNoPad(identity.instancePublicKey),
      status: "active",
    },
    issued_at: issuedAt,
    expires_at: expiresAt,
    lease_epoch: 1,
    harness_signature: {
      key_id: identity.instanceKeyId,
      algorithm: "Ed25519",
      value: "",
    },
  };
  lease.harness_signature = signRecordExcluding(
    lease as unknown as Record<string, unknown>,
    ["harness_signature"],
    identity.instancePrivateKey,
    identity.instanceKeyId,
  );

  return {
    version: SPEC_PACKAGE_VERSION,
    network_id: identity.networkId,
    constitution_hash: identity.constitutionHash,
    org_id: identity.orgId,
    principal_id: identity.principalId,
    harness_id: identity.harnessId,
    instance_id: identity.instanceId,
    org_key_id: identity.orgKeyId,
    human_key_id: identity.humanKeyId,
    instance_key_id: identity.instanceKeyId,
    org_public_key: hexEncode(identity.orgPublicKey),
    human_public_key: hexEncode(identity.humanPublicKey),
    instance_public_key: hexEncode(identity.instancePublicKey),
    encryption_public_key: hexEncode(identity.encryptionPublicKey),
    principal: identity.principal,
    harness: identity.harness,
    lease,
    cards,
  };
}

/**
 * Parse and cryptographically verify a peer bundle exported by `a2a-node peer export`
 * or another SDK instance.
 */
export function importPeerBundle(raw: string | Uint8Array): VerifiedPeer {
  const parsed = parseStrictIjson(raw) as unknown as PeerBundle;
  validateIdentifier("org", parsed.org_id);
  validateIdentifier("principal", parsed.principal_id);
  validateIdentifier("harness", parsed.harness_id);

  const orgPublicKey = hexDecode(parsed.org_public_key);
  const humanPublicKey = hexDecode(parsed.human_public_key);
  const instancePublicKey = hexDecode(parsed.instance_public_key);
  const encryptionPublicKey = hexDecode(parsed.encryption_public_key);
  if (
    orgPublicKey.length !== 32 ||
    humanPublicKey.length !== 32 ||
    instancePublicKey.length !== 32 ||
    encryptionPublicKey.length !== 32
  ) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer public key length invalid");
  }

  if (parsed.principal.org_id !== parsed.org_id || parsed.principal.principal_id !== parsed.principal_id) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer principal metadata mismatch");
  }
  verifyRecordExcluding(
    parsed.principal as unknown as Record<string, unknown>,
    parsed.principal.org_attestation,
    ["org_attestation"],
    orgPublicKey,
  );

  if (
    parsed.harness.org_id !== parsed.org_id ||
    parsed.harness.harness_id !== parsed.harness_id ||
    parsed.harness.owner_principal_id !== parsed.principal_id
  ) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer harness metadata mismatch");
  }
  const harnessStmt: Record<string, unknown> = { ...(parsed.harness as unknown as Record<string, unknown>) };
  delete harnessStmt.owner_attestation;
  delete harnessStmt.record_signature;
  if (parsed.harness.owner_attestation.statement_hash !== sha256Jcs(harnessStmt)) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer harness statement_hash mismatch");
  }
  verifyRecordExcluding(
    parsed.harness.owner_attestation as unknown as Record<string, unknown>,
    parsed.harness.owner_attestation.signature,
    ["signature"],
    humanPublicKey,
  );

  if (
    parsed.lease.harness_id !== parsed.harness_id ||
    parsed.lease.instance_id !== parsed.instance_id
  ) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer lease metadata mismatch");
  }
  if (
    parsed.lease.instance_public_key.algorithm !== "Ed25519" ||
    parsed.lease.instance_public_key.status !== "active"
  ) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer lease instance_public_key must be active Ed25519");
  }
  const leaseInstancePub = decodeBase64UrlNoPad(parsed.lease.instance_public_key.public_key);
  if (
    leaseInstancePub.length !== instancePublicKey.length ||
    Buffer.compare(leaseInstancePub, instancePublicKey) !== 0
  ) {
    throw new A2aError(
      "ID_OWNERSHIP_CHAIN_INVALID",
      "peer lease.instance_public_key does not match instance_public_key",
    );
  }
  const harnessSigningMatch = parsed.harness.signing_keys.find(
    (key) =>
      key.key_id === parsed.lease.harness_signature.key_id &&
      key.algorithm === "Ed25519" &&
      key.status === "active",
  );
  if (!harnessSigningMatch) {
    throw new A2aError(
      "ID_OWNERSHIP_CHAIN_INVALID",
      "peer harness.signing_keys missing active key for lease.harness_signature.key_id",
    );
  }
  const harnessInstancePub = decodeBase64UrlNoPad(harnessSigningMatch.public_key);
  if (
    harnessInstancePub.length !== instancePublicKey.length ||
    Buffer.compare(harnessInstancePub, instancePublicKey) !== 0
  ) {
    throw new A2aError(
      "ID_OWNERSHIP_CHAIN_INVALID",
      "peer harness.signing_keys public key does not match instance_public_key",
    );
  }
  verifyRecordExcluding(
    parsed.lease as unknown as Record<string, unknown>,
    parsed.lease.harness_signature,
    ["harness_signature"],
    instancePublicKey,
  );

  for (const card of parsed.cards) {
    if (card.provider.org_id !== parsed.org_id || card.network_id !== parsed.network_id) {
      throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer capability card org/network mismatch");
    }
    verifyRecordExcluding(
      card as unknown as Record<string, unknown>,
      card.card_signature,
      ["card_signature"],
      orgPublicKey,
    );
  }

  return {
    bundle: parsed,
    orgPublicKey,
    humanPublicKey,
    instancePublicKey,
    encryptionPublicKey,
  };
}


export function peerOrgKeyFingerprint(peer: VerifiedPeer): string {
  return sha256Jcs(hexEncode(peer.orgPublicKey));
}

/**
 * Enforce `org_id -> org public key` pinning. A changed key is accepted only
 * when the incoming bundle carries a valid KeyRotation chain from the pinned
 * key to the new key.
 */
export function assertPeerContinuity(previous: VerifiedPeer, incoming: VerifiedPeer): void {
  if (previous.bundle.org_id !== incoming.bundle.org_id) {
    throw new A2aError("ID_OWNERSHIP_CHAIN_INVALID", "peer org_id changed across imports");
  }
  if (Buffer.compare(previous.orgPublicKey, incoming.orgPublicKey) === 0) {
    return;
  }
  const rotations = incoming.bundle.key_rotations ?? [];
  if (rotations.length === 0) {
    throw new A2aError(
      "ID_OWNERSHIP_CHAIN_INVALID",
      `peer ${incoming.bundle.org_id} org public key changed without a valid KeyRotation chain`,
    );
  }
  const excluded = ["old_key_signature", "new_key_signature", "recovery_attestations"] as const;
  let epoch = previous.bundle.harness.key_epoch;
  let currentKey = previous.orgPublicKey;
  let currentKeyId = previous.bundle.org_key_id;
  let previousValidFrom = Date.parse(previous.bundle.harness.valid_from);
  if (Number.isNaN(previousValidFrom)) {
    throw new A2aError("ID_ROTATION_INVALID", "invalid previous harness valid_from timestamp");
  }
  for (const rotation of rotations) {
    if (
      rotation.record_type !== "KeyRotation" ||
      rotation.harness_id !== previous.bundle.harness.harness_id ||
      rotation.new_epoch !== epoch + 1 ||
      rotation.old_key_id !== currentKeyId
    ) {
      throw new A2aError(
        "ID_ROTATION_INVALID",
        "peer KeyRotation chain epoch/harness/old_key_id mismatch",
      );
    }
    const rotationValidFrom = Date.parse(rotation.valid_from);
    if (Number.isNaN(rotationValidFrom) || rotationValidFrom < previousValidFrom) {
      throw new A2aError("ID_ROTATION_INVALID", "peer KeyRotation valid_from is not monotonic");
    }
    let nextKey: Uint8Array;
    try {
      nextKey = decodeBase64UrlNoPad(rotation.new_key.public_key);
      verifyRecordExcluding(
        rotation as unknown as Record<string, unknown>,
        rotation.new_key_signature,
        excluded,
        nextKey,
      );
      if (rotation.reason === "routine" || rotation.reason === "suspected_compromise") {
        if (!rotation.old_key_signature) {
          throw new A2aError("ID_ROTATION_INVALID", "missing old key rotation signature");
        }
        verifyRecordExcluding(
          rotation as unknown as Record<string, unknown>,
          rotation.old_key_signature,
          excluded,
          currentKey,
        );
      } else if (rotation.reason === "recovery") {
        if (rotation.recovery_attestations.length < 2) {
          throw new A2aError("ID_RECOVERY_QUORUM_MISSING", "recovery rotation needs two attestations");
        }
        const signerIds = new Set<string>();
        for (const attestation of rotation.recovery_attestations) {
          if (signerIds.has(attestation.key_id)) {
            throw new A2aError("ID_RECOVERY_QUORUM_MISSING", "duplicate recovery signer");
          }
          signerIds.add(attestation.key_id);
          let candidate: Uint8Array;
          if (attestation.key_id === currentKeyId) {
            candidate = currentKey;
          } else if (attestation.key_id === rotation.new_key.key_id) {
            candidate = nextKey;
          } else {
            throw new A2aError("ID_ROTATION_INVALID", "recovery attestation key_id is not authorized");
          }
          verifyRecordExcluding(
            rotation as unknown as Record<string, unknown>,
            attestation,
            excluded,
            candidate,
          );
        }
      } else {
        throw new A2aError("ID_ROTATION_INVALID", `unknown rotation reason ${rotation.reason}`);
      }
    } catch (err) {
      if (err instanceof A2aError && (err.code === "ID_ROTATION_INVALID" || err.code === "ID_RECOVERY_QUORUM_MISSING")) {
        throw err;
      }
      throw new A2aError("ID_ROTATION_INVALID", `peer KeyRotation verification failed: ${(err as Error).message}`);
    }
    if (nextKey.length !== 32) {
      throw new A2aError("ID_ROTATION_INVALID", "rotated org public key must be 32 bytes");
    }
    epoch = rotation.new_epoch;
    currentKey = nextKey;
    currentKeyId = rotation.new_key.key_id;
    previousValidFrom = rotationValidFrom;
  }
  if (
    Buffer.compare(currentKey, incoming.orgPublicKey) !== 0 ||
    incoming.bundle.harness.key_epoch !== epoch ||
    incoming.bundle.org_key_id !== currentKeyId
  ) {
    throw new A2aError(
      "ID_ROTATION_INVALID",
      "peer KeyRotation chain does not terminate at the new org key",
    );
  }
}
