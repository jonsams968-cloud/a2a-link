import { A2aError } from "./errors.js";
import {
  jcsBytes,
  parseStrictIjson,
  sha256Jcs,
  validateIjsonValue,
  type JsonValue,
} from "./json.js";
import {
  DIGEST_DOMAIN,
  SUPPORTED_NORMALIZATION_VERSIONS,
  type Action,
  type CompensationKind,
  type CompensationPlan,
  type EndpointRef,
  type IdentityChain,
  type NormalizedConstraints,
  type OperationDigestInput,
  type RateLimit,
  type RiskClass,
  type SideEffect,
} from "./types.js";

const ROOT_FIELDS = [
  "digest_domain",
  "network_id",
  "constitution_hash",
  "trace_id",
  "task_id",
  "caller",
  "resource_org_id",
  "executor",
  "resource",
  "operation",
  "parameters",
  "risk_class",
  "side_effect",
  "normalized_constraints",
  "compensation_plan",
  "normalization_version",
] as const;

const CALLER_FIELDS = [
  "org_id",
  "principal_id",
  "harness_id",
  "instance_id",
  "key_epoch",
] as const;

const EXECUTOR_FIELDS = ["org_id", "harness_id", "instance_id"] as const;

const CONSTRAINTS_FIELDS = [
  "max_cost",
  "currency",
  "max_effect_count",
  "rate_limit",
  "data_scope",
  "regions",
  "max_delegation_depth",
] as const;

const RATE_LIMIT_FIELDS = ["count", "window_seconds"] as const;

const COMPENSATION_PLAN_FIELDS = [
  "plan_id",
  "prepare_action",
  "commit_action",
  "compensate_action",
  "compensation_kind",
  "compensation_deadline",
  "irreversibility_notice",
] as const;

const VALID_ACTIONS = new Set<string>([
  "resource.read",
  "resource.prepare",
  "resource.commit",
  "resource.compensate",
]);
const VALID_RISK_CLASSES = new Set<string>(["A", "B", "C"]);
const VALID_SIDE_EFFECTS = new Set<string>([
  "none",
  "reversible",
  "compensatable",
  "irreversible",
]);
const VALID_COMPENSATION_KINDS = new Set<string>(["none", "automatic", "manual"]);

/**
 * Normalize a decimal string identically to Rust `DecimalString::normalize`.
 */
export function normalizeDecimalString(value: string): string {
  if (
    value.length === 0 ||
    value.includes("e") ||
    value.includes("E") ||
    value.includes("+") ||
    value.includes(" ") ||
    value.startsWith(".") ||
    value.endsWith(".")
  ) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid normalized decimal: ${value}`);
  }
  const negative = value.startsWith("-");
  const unsigned = negative ? value.slice(1) : value;
  const parts = unsigned.split(".");
  if (parts.length > 2) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid normalized decimal: ${value}`);
  }
  const rawInt = parts[0] ?? "";
  const rawFrac = parts[1];
  if (
    rawInt.length === 0 ||
    !/^[0-9]+$/.test(rawInt) ||
    (rawInt.length > 1 && rawInt.startsWith("0")) ||
    (rawFrac !== undefined && (rawFrac.length === 0 || !/^[0-9]+$/.test(rawFrac)))
  ) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid normalized decimal: ${value}`);
  }
  const trimmedInt = rawInt.replace(/^0+/, "") || "0";
  const trimmedFrac = rawFrac ? rawFrac.replace(/0+$/, "") : "";
  const isZero = trimmedInt === "0" && trimmedFrac.length === 0;
  let out = "";
  if (negative && !isZero) {
    out += "-";
  }
  out += trimmedInt;
  if (trimmedFrac.length > 0) {
    out += `.${trimmedFrac}`;
  }
  return out;
}

/**
 * Explicit whitelisted Unicode NFC normalization helper.
 */
export function normalizeNfc(value: string): string {
  return value.normalize("NFC");
}

function asExactObject(
  value: unknown,
  expectedFields: readonly string[],
  label: string,
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `${label} must be an object`);
  }
  const obj = value as Record<string, unknown>;
  const actualKeys = Object.keys(obj);
  for (const key of expectedFields) {
    if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined) {
      throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `${label} missing field: ${key}`);
    }
  }
  const expectedSet = new Set(expectedFields);
  for (const key of actualKeys) {
    if (!expectedSet.has(key)) {
      throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `${label} contains extra field: ${key}`);
    }
  }
  return obj;
}

function requireString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `${label} must be a string`);
  }
  return value;
}

function requireSafeInt(value: unknown, min: number, max: number, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    !Number.isSafeInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new A2aError(
      "POLICY_DIGEST_INPUT_INVALID",
      `${label} must be an integer in [${min}, ${max}]`,
    );
  }
  return value;
}

function validateAndNormalizeCaller(value: unknown): IdentityChain {
  const obj = asExactObject(value, CALLER_FIELDS, "caller");
  return {
    org_id: requireString(obj.org_id, "caller.org_id"),
    principal_id: requireString(obj.principal_id, "caller.principal_id"),
    harness_id: requireString(obj.harness_id, "caller.harness_id"),
    instance_id: requireString(obj.instance_id, "caller.instance_id"),
    key_epoch: requireSafeInt(obj.key_epoch, 1, Number.MAX_SAFE_INTEGER, "caller.key_epoch"),
  };
}

function validateAndNormalizeExecutor(value: unknown): EndpointRef {
  const obj = asExactObject(value, EXECUTOR_FIELDS, "executor");
  return {
    org_id: requireString(obj.org_id, "executor.org_id"),
    harness_id: requireString(obj.harness_id, "executor.harness_id"),
    instance_id: requireString(obj.instance_id, "executor.instance_id"),
  };
}

function validateRateLimit(value: unknown): RateLimit {
  const obj = asExactObject(value, RATE_LIMIT_FIELDS, "normalized_constraints.rate_limit");
  return {
    count: requireSafeInt(obj.count, 1, 4_294_967_295, "rate_limit.count"),
    window_seconds: requireSafeInt(
      obj.window_seconds,
      1,
      4_294_967_295,
      "rate_limit.window_seconds",
    ),
  };
}

function validateAndNormalizeConstraints(value: unknown): NormalizedConstraints {
  const obj = asExactObject(value, CONSTRAINTS_FIELDS, "normalized_constraints");
  const maxCost = normalizeDecimalString(
    requireString(obj.max_cost, "normalized_constraints.max_cost"),
  );
  if (obj.currency !== null) {
    throw new A2aError(
      "POLICY_DIGEST_INPUT_INVALID",
      "normalized_constraints.currency must be null",
    );
  }
  if (!Array.isArray(obj.regions)) {
    throw new A2aError(
      "POLICY_DIGEST_INPUT_INVALID",
      "normalized_constraints.regions must be an array",
    );
  }
  const regionsRaw = obj.regions.map((item, idx) =>
    requireString(item, `normalized_constraints.regions[${idx}]`),
  );
  // Sort lexicographically by UTF-8 bytes, matching Rust `String::cmp`, and dedup.
  regionsRaw.sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
  const regions: string[] = [];
  for (const region of regionsRaw) {
    if (regions[regions.length - 1] !== region) {
      regions.push(region);
    }
  }
  return {
    max_cost: maxCost,
    currency: null,
    max_effect_count: requireSafeInt(
      obj.max_effect_count,
      1,
      4_294_967_295,
      "normalized_constraints.max_effect_count",
    ),
    rate_limit: validateRateLimit(obj.rate_limit),
    data_scope: requireString(obj.data_scope, "normalized_constraints.data_scope"),
    regions,
    max_delegation_depth: requireSafeInt(
      obj.max_delegation_depth,
      0,
      2,
      "normalized_constraints.max_delegation_depth",
    ),
  };
}

function requireAction(value: unknown, label: string): Action {
  const s = requireString(value, label);
  if (!VALID_ACTIONS.has(s)) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid action ${s} for ${label}`);
  }
  return s as Action;
}

function validateCompensationPlan(value: unknown): CompensationPlan | null {
  if (value === null) {
    return null;
  }
  const obj = asExactObject(value, COMPENSATION_PLAN_FIELDS, "compensation_plan");
  const prepareAction =
    obj.prepare_action === null
      ? null
      : requireAction(obj.prepare_action, "compensation_plan.prepare_action");
  const commitAction = requireAction(obj.commit_action, "compensation_plan.commit_action");
  const compensateAction =
    obj.compensate_action === null
      ? null
      : requireAction(obj.compensate_action, "compensation_plan.compensate_action");
  const kind = requireString(obj.compensation_kind, "compensation_plan.compensation_kind");
  if (!VALID_COMPENSATION_KINDS.has(kind)) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid compensation_kind: ${kind}`);
  }
  const deadline =
    obj.compensation_deadline === null
      ? null
      : requireString(obj.compensation_deadline, "compensation_plan.compensation_deadline");
  const notice =
    obj.irreversibility_notice === null
      ? null
      : requireString(obj.irreversibility_notice, "compensation_plan.irreversibility_notice");
  return {
    plan_id: requireString(obj.plan_id, "compensation_plan.plan_id"),
    prepare_action: prepareAction,
    commit_action: commitAction,
    compensate_action: compensateAction,
    compensation_kind: kind as CompensationKind,
    compensation_deadline: deadline,
    irreversibility_notice: notice,
  };
}

/**
 * Validate and normalize a 16-field `OperationDigestInput` per v0.2.1.
 */
export function validateAndNormalizeOperationDigestInput(input: unknown): OperationDigestInput {
  const obj = asExactObject(input, ROOT_FIELDS, "OperationDigestInput");
  const digestDomain = requireString(obj.digest_domain, "digest_domain");
  if (digestDomain !== DIGEST_DOMAIN) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `unsupported digest_domain: ${digestDomain}`);
  }
  const normalizationVersion = requireString(obj.normalization_version, "normalization_version");
  if (
    !SUPPORTED_NORMALIZATION_VERSIONS.includes(
      normalizationVersion as (typeof SUPPORTED_NORMALIZATION_VERSIONS)[number],
    )
  ) {
    throw new A2aError(
      "POLICY_DIGEST_INPUT_INVALID",
      `unsupported normalization_version: ${normalizationVersion}`,
    );
  }
  const resource = requireString(obj.resource, "resource");
  if (!resource.startsWith("a2a://") || resource.includes("*") || resource.trim().length === 0) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", "resource must be an exact a2a:// URI");
  }
  const operation = requireAction(obj.operation, "operation");
  const riskClass = requireString(obj.risk_class, "risk_class");
  if (!VALID_RISK_CLASSES.has(riskClass)) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid risk_class: ${riskClass}`);
  }
  const sideEffect = requireString(obj.side_effect, "side_effect");
  if (!VALID_SIDE_EFFECTS.has(sideEffect)) {
    throw new A2aError("POLICY_DIGEST_INPUT_INVALID", `invalid side_effect: ${sideEffect}`);
  }
  if (riskClass === "A" && sideEffect !== "none" && sideEffect !== "reversible") {
    throw new A2aError(
      "POLICY_DIGEST_INPUT_INVALID",
      "A-class side_effect must be none or reversible",
    );
  }
  validateIjsonValue(obj.parameters);

  return {
    digest_domain: digestDomain,
    network_id: requireString(obj.network_id, "network_id"),
    constitution_hash: requireString(obj.constitution_hash, "constitution_hash"),
    trace_id: requireString(obj.trace_id, "trace_id"),
    task_id: requireString(obj.task_id, "task_id"),
    caller: validateAndNormalizeCaller(obj.caller),
    resource_org_id: requireString(obj.resource_org_id, "resource_org_id"),
    executor: validateAndNormalizeExecutor(obj.executor),
    resource,
    operation,
    parameters: obj.parameters as JsonValue,
    risk_class: riskClass as RiskClass,
    side_effect: sideEffect as SideEffect,
    normalized_constraints: validateAndNormalizeConstraints(obj.normalized_constraints),
    compensation_plan: validateCompensationPlan(obj.compensation_plan),
    normalization_version: normalizationVersion,
  };
}

export function operationDigestJcsBytes(input: unknown): Uint8Array {
  const normalized = validateAndNormalizeOperationDigestInput(input);
  return jcsBytes(normalized);
}

export function operationDigest(input: unknown): string {
  const normalized = validateAndNormalizeOperationDigestInput(input);
  return sha256Jcs(normalized);
}

export function operationDigestFromSlice(raw: string | Uint8Array): string {
  try {
    const parsed = parseStrictIjson(raw);
    return operationDigest(parsed);
  } catch (err) {
    if (err instanceof A2aError) {
      throw new A2aError("POLICY_DIGEST_INPUT_INVALID", err.message);
    }
    throw err;
  }
}
