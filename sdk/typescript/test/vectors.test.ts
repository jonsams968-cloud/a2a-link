import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  A2aError,
  normalizeDecimalString,
  normalizeNfc,
  operationDigest,
  operationDigestFromSlice,
  operationDigestJcsBytes,
  parseStrictIjson,
  sha256Hex,
  validateAndNormalizeOperationDigestInput,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../../..");
const golden = JSON.parse(
  readFileSync(path.join(repoRoot, "spec/v0.2.1/a2a-v0.2-golden-v21a.json"), "utf8"),
);

function cloneGoldenInput(): Record<string, unknown> {
  return structuredClone(golden.operation_digest_input) as Record<string, unknown>;
}

function assertDigestInvalid(fn: () => unknown): void {
  assert.throws(fn, (err: unknown) => {
    assert(err instanceof A2aError);
    assert.equal(err.code, "POLICY_DIGEST_INPUT_INVALID");
    return true;
  });
}

test("V-21a golden vector is byte-identical (1457 bytes, sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs)", () => {
  const input = cloneGoldenInput();
  const jcs = operationDigestJcsBytes(input);
  assert.equal(jcs.length, 1457);
  assert.equal(Buffer.from(jcs).toString("utf8"), golden.jcs_utf8);
  assert.equal(sha256Hex(jcs), golden.sha256_hex);
  assert.equal(operationDigest(input), golden.operation_digest);
});

test("V-21b rejects extra fields instead of silently ignoring them", () => {
  const input = cloneGoldenInput();
  input.unexpected = true;
  assertDigestInvalid(() => operationDigest(input));
});

test("V-21c rejects missing fields and missing explicit null", () => {
  const missing = cloneGoldenInput();
  delete missing.resource_org_id;
  assertDigestInvalid(() => operationDigest(missing));

  const missingNull = cloneGoldenInput();
  delete missingNull.compensation_plan;
  assertDigestInvalid(() => operationDigest(missingNull));
});

test("V-21d normalizes only DecimalString and rejects JSON decimal/exponent/unsafe numbers", () => {
  assert.equal(normalizeDecimalString("1.10"), "1.1");
  assert.equal(normalizeDecimalString("-0.00"), "0");
  assert.throws(() => normalizeDecimalString("1e0"), A2aError);

  const numeric = cloneGoldenInput();
  (numeric.normalized_constraints as Record<string, unknown>).max_cost = 1.1;
  assertDigestInvalid(() => operationDigest(numeric));

  const unsafeInt = cloneGoldenInput();
  unsafeInt.parameters = 9_007_199_254_740_992;
  assertDigestInvalid(() => operationDigest(unsafeInt));
});

test("V-21e scopes NFC to whitelisted helper and rejects unknown normalization_version", () => {
  assert.equal(normalizeNfc("e\u0301"), "é");
  const nfd = cloneGoldenInput();
  nfd.parameters = { label: "e\u0301" };
  const nfc = cloneGoldenInput();
  nfc.parameters = { label: "é" };
  assert.notEqual(operationDigest(nfd), operationDigest(nfc));

  const unsupported = cloneGoldenInput();
  unsupported.normalization_version = "unknown/v99";
  assertDigestInvalid(() => operationDigest(unsupported));
});

test("V-21f sorts only declared unordered arrays (regions) and preserves parameter array order", () => {
  const base = cloneGoldenInput();
  const expected = operationDigest(base);

  const reordered = cloneGoldenInput();
  const constraints = reordered.normalized_constraints as { regions: string[] };
  constraints.regions = ["us-east", "eu-west", "eu-west"];
  assert.equal(operationDigest(reordered), expected);

  const orderedA = cloneGoldenInput();
  orderedA.parameters = ["first", "second"];
  const orderedB = cloneGoldenInput();
  orderedB.parameters = ["second", "first"];
  assert.notEqual(operationDigest(orderedA), operationDigest(orderedB));
});

test("V-21g excludes external authorization fields from digest computation", () => {
  const expected = operationDigest(cloneGoldenInput());
  const raw = JSON.stringify(cloneGoldenInput());
  for (const excluded of [
    "message_id",
    "nonce",
    "capability_id",
    "approval_id",
    "policy_hash",
    "revocation_epoch",
    "issued_at",
    "signature",
  ]) {
    assert(!raw.includes(`"${excluded}"`), `digest input unexpectedly contains ${excluded}`);
  }
  const withContext = {
    operation: cloneGoldenInput(),
    policy_hash: "sha256:new",
    nonce: "different",
  };
  assert.equal(operationDigest(withContext.operation), expected);
});

test("V-21h rejects wildcard resources and display-name operations", () => {
  const wildcard = cloneGoldenInput();
  wildcard.resource = "a2a://org-b.example/ledger/*";
  assertDigestInvalid(() => operationDigest(wildcard));

  const displayName = cloneGoldenInput();
  displayName.operation = "Commit ledger entry";
  assertDigestInvalid(() => operationDigest(displayName));
});

test("strict I-JSON rejects nested duplicate keys and non-I-JSON numbers", () => {
  const canonical: string = golden.jcs_utf8;
  const duplicate = canonical.replace(
    '"entry_id":"entry-001"',
    '"entry_id":"first","entry_id":"entry-001"',
  );
  assertDigestInvalid(() => operationDigestFromSlice(duplicate));
  assert.equal(operationDigestFromSlice(canonical), golden.operation_digest);

  assert.throws(() => parseStrictIjson('{"a":1,"a":2}'), A2aError);
  assert.throws(() => parseStrictIjson("1e0"), A2aError);
  assert.throws(() => parseStrictIjson("9007199254740992"), A2aError);
});

test("schema boundaries reject invalid resource scheme, zero epochs/limits, and depth > 2", () => {
  const mutators: Array<(input: Record<string, unknown>) => void> = [
    (i) => {
      i.resource = "https://example.com/resource";
    },
    (i) => {
      (i.caller as Record<string, unknown>).key_epoch = 0;
    },
    (i) => {
      (i.normalized_constraints as Record<string, unknown>).max_effect_count = 0;
    },
    (i) => {
      (i.normalized_constraints as Record<string, unknown>).max_delegation_depth = 3;
    },
    (i) => {
      ((i.normalized_constraints as Record<string, unknown>).rate_limit as Record<string, unknown>)
        .count = 0;
    },
    (i) => {
      ((i.normalized_constraints as Record<string, unknown>).rate_limit as Record<string, unknown>)
        .window_seconds = 0;
    },
  ];
  for (const mutate of mutators) {
    const candidate = cloneGoldenInput();
    mutate(candidate);
    assertDigestInvalid(() => operationDigest(candidate));
  }
});

test("regions sort by UTF-8 byte order (non-BMP U+10000 after BMP U+E000, matching Rust String::cmp)", () => {
  const input = cloneGoldenInput();
  const constraints = input.normalized_constraints as { regions: string[] };
  constraints.regions = ["\u{10000}", "\uE000"];
  const normalized = validateAndNormalizeOperationDigestInput(input);
  assert.deepEqual(normalized.normalized_constraints.regions, ["\uE000", "\u{10000}"]);
});
