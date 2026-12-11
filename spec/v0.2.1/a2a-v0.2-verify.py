#!/usr/bin/env python3
"""a2a-link v0.2 conformance verifier.

Standalone, stdlib-only. Place next to the six v0.2 JSON files:
  a2a-v0.2-schemas.json
  a2a-v0.2-state-machines.json
  a2a-v0.2-error-codes.json
  a2a-v0.2-golden-v21a.json
  a2a-v0.2-rust-workspace.json
  a2a-v0.2-test-vectors.json

It checks:
  1. all six files are syntactically valid JSON;
  2. the V-21a golden vector recomputes: RFC 8785 JCS -> SHA-256 -> sha256:<b64url>
     and matches both the fixture bytes and the frozen digest string;
  3. every error code / state / dispatch_state / reconciliation_state / core audit
     event referenced by the test vectors exists in the v0.2 single source of truth;
  4. cross-file enum consistency (schemas vs state machines) and that every state
     machine's audit events / error codes resolve in the catalog.
Exit code 0 == PASS, 1 == FAIL.
"""
import json, hashlib, base64, sys, os

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = [
    "a2a-v0.2-schemas.json",
    "a2a-v0.2-state-machines.json",
    "a2a-v0.2-error-codes.json",
    "a2a-v0.2-golden-v21a.json",
    "a2a-v0.2-rust-workspace.json",
    "a2a-v0.2-test-vectors.json",
]

errors = []
def check(cond, msg):
    if cond:
        return True
    errors.append(msg)
    return False

docs = {}
print("== 1. JSON syntax ==")
for fn in FILES:
    p = os.path.join(HERE, fn)
    try:
        with open(p, encoding="utf-8") as f:
            docs[fn] = json.load(f)
        print(f"  ok   {fn}")
    except FileNotFoundError:
        print(f"  MISS {fn}")
        errors.append(f"missing {fn}")
    except Exception as e:
        print(f"  FAIL {fn}: {e}")
        errors.append(f"invalid JSON {fn}: {e}")
if errors:
    print("\nRESULT: FAIL (syntax/missing)")
    sys.exit(1)

schemas = docs["a2a-v0.2-schemas.json"]
sm      = docs["a2a-v0.2-state-machines.json"]
err     = docs["a2a-v0.2-error-codes.json"]
golden  = docs["a2a-v0.2-golden-v21a.json"]
vectors = docs["a2a-v0.2-test-vectors.json"]

# ---- single source of truth ----
codes = {c["code"]: c["retry_class"] for c in err["codes"]}
check(len(codes) == len(err["codes"]), "duplicate error code present")
check(all(rc in ("R", "N", "C") for rc in codes.values()), "error code with invalid retry_class")
core_events = [e["name"] for e in err["audit_catalog"]["core_events"]]
audit = set(core_events)
check(len(audit) == len(core_events), "duplicate core audit event name")
import re
ev_re = re.compile(err["audit_catalog"]["event_name_pattern"])
for name in core_events:
    check(bool(ev_re.match(name)), f"core event name violates pattern: {name}")

task_states = set(sm["task_state_machine"]["states"])
effect_states = set(sm["effect_state_machine"]["states"])
dispatch_states = set(sm["effect_state_machine"]["dispatch_states"])
recon_states = set(sm["reconciliation_state_machine"]["states"])

print("\n== 2. V-21a RFC 8785 JCS + SHA-256 recompute ==")
inp = golden["operation_digest_input"]
# This fixture is ASCII; RFC 8785 ordering == sorted keys, no whitespace, UTF-8.
canon = json.dumps(inp, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
canon_bytes = canon.encode("utf-8")
check(len(canon_bytes) == golden["jcs_byte_length"],
      f"jcs length {len(canon_bytes)} != fixture {golden['jcs_byte_length']}")
check(canon == golden["jcs_utf8"], "recomputed JCS bytes differ from fixture")
sha_hex = hashlib.sha256(canon_bytes).hexdigest()
check(sha_hex == golden["sha256_hex"], f"sha256 {sha_hex} != fixture {golden['sha256_hex']}")
digest = "sha256:" + base64.urlsafe_b64encode(hashlib.sha256(canon_bytes).digest()).rstrip(b"=").decode()
check(digest == golden["operation_digest"], f"digest {digest} != fixture {golden['operation_digest']}")
check(digest == "sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs",
      "digest differs from the frozen value in the issue")
check(hashlib.sha256(golden["jcs_utf8"].encode("utf-8")).hexdigest() == golden["sha256_hex"],
      "fixture's own jcs_utf8 does not hash to its sha256_hex")
check(len(inp) == 16, f"OperationDigestInput has {len(inp)} fields, expected 16")
for ev in golden.get("expected", {}).get("audit_event", "").split(","):
    if ev:
        check(ev.strip() in audit, f"golden audit event not in catalog: {ev}")
print(f"  jcs_byte_length = {len(canon_bytes)}")
print(f"  sha256_hex      = {sha_hex}")
print(f"  operation_digest= {digest}")

print("\n== 3. Cross-file enum consistency ==")
def contract_enum(path):
    return set(path)
receipt = schemas["contracts"]["ReceiptAudit"]["$defs"]
task_schema_states = set(receipt["TaskReceipt"]["properties"]["task_state"]["enum"])
effect_schema_states = set(receipt["EffectSnapshot"]["properties"]["state"]["enum"])
dispatch_schema_states = set(receipt["EffectSnapshot"]["properties"]["dispatch_state"]["enum"])
recon_schema_states = set(receipt["TaskReceipt"]["properties"]["reconciliation_state"]["enum"])
check(task_schema_states == task_states, f"task_state enum mismatch schema vs state machine: {task_schema_states ^ task_states}")
check(effect_schema_states == effect_states, f"effect.state enum mismatch: {effect_schema_states ^ effect_states}")
check(dispatch_schema_states == dispatch_states, f"dispatch_state enum mismatch: {dispatch_schema_states ^ dispatch_states}")
check(recon_schema_states == recon_states, f"reconciliation enum mismatch: {recon_schema_states ^ recon_states}")
od_required = set(schemas["contracts"]["Policy"]["$defs"]["OperationDigestInput"]["required"])
check(len(od_required) == 16, f"OperationDigestInput schema requires {len(od_required)} fields, expected 16")
# state machine audit events / codes resolve
def walk_transitions(machine_name, trans):
    for t in trans:
        ev = t.get("audit_event")
        if ev:
            check(ev in audit, f"{machine_name} audit event not in catalog: {ev}")
        cd = t.get("code")
        if cd:
            check(cd in codes, f"{machine_name} error code not in catalog: {cd}")
walk_transitions("task", sm["task_state_machine"]["transitions"])
walk_transitions("effect", sm["effect_state_machine"]["transitions"])
walk_transitions("reconciliation", sm["reconciliation_state_machine"]["transitions"])
for f in sm["effect_state_machine"].get("forbidden_transitions", []):
    if "code" in f:
        check(f["code"] in codes, f"forbidden transition code not in catalog: {f['code']}")

# legal effect edges for transition validation
legal_edges = set()
for t in sm["effect_state_machine"]["transitions"]:
    tos = t["to"] if isinstance(t["to"], list) else [t["to"]]
    for y in tos:
        legal_edges.add((t["from"], y))

print("\n== 4. Test vectors vs single source of truth ==")
allowed_results = {"accepted", "rejected", "returns_original_receipt", "require_approval", "deferred"}
seen_ids = set()
n_neg = n_pos = n_other = 0
used_codes, used_events = set(), set()
for v in vectors["vectors"]:
    vid = v["id"]
    check(vid not in seen_ids, f"duplicate vector id: {vid}")
    seen_ids.add(vid)
    e = v["expected"]
    if e.get("code") is not None:
        code = e["code"]
        used_codes.add(code)
        check(code in codes, f"[{vid}] unknown error code {code}")
        if code in codes:
            check(e["retry_class"] == codes[code],
                  f"[{vid}] retry_class {e['retry_class']} != source {codes[code]}")
            check(e["retryable"] == (codes[code] == "R"),
                  f"[{vid}] retryable inconsistent with retry_class")
    else:
        check(e["retry_class"] is None, f"[{vid}] code is null but retry_class set")
        check(e["retryable"] is False, f"[{vid}] code is null but retryable true")
    check(e["result"] in allowed_results, f"[{vid}] unknown result {e['result']}")
    ts = e.get("task_state")
    if ts is not None:
        check(ts in task_states, f"[{vid}] task_state not in machine: {ts}")
    eff = e.get("effect")
    if eff is not None:
        f_, t_ = eff["from"], eff["to"]
        check(f_ in effect_states, f"[{vid}] effect.from not in machine: {f_}")
        check(t_ in effect_states, f"[{vid}] effect.to not in machine: {t_}")
        if e.get("code") == "RCPT_INVALID_STATE_TRANSITION":
            check(not (f_ == t_ or (f_, t_) in legal_edges),
                  f"[{vid}] marked illegal but transition {f_}->{t_} is legal")
        else:
            check(f_ == t_ or (f_, t_) in legal_edges,
                  f"[{vid}] expected transition {f_}->{t_} is not a legal effect edge")
    ds = e.get("dispatch_state")
    if ds is not None:
        check(ds in dispatch_states, f"[{vid}] dispatch_state not in enum: {ds}")
    rs = e.get("reconciliation_state")
    if rs is not None:
        check(rs in recon_states, f"[{vid}] reconciliation_state not in enum: {rs}")
    sec = e["side_effect_count"]
    check(sec == "unknown" or (isinstance(sec, int) and sec >= 0),
          f"[{vid}] side_effect_count must be non-negative int or 'unknown'")
    for ev in e.get("audit_events", []):
        used_events.add(ev)
        check(ev in audit, f"[{vid}] audit event not in core catalog: {ev}")
    if e["result"] == "rejected":
        n_neg += 1
    elif e["result"] in ("accepted", "returns_original_receipt"):
        n_pos += 1
    else:
        n_other += 1

check(vectors.get("counts", {}).get("total") == len(vectors["vectors"]),
      "counts.total does not match vector length")

print(f"  vectors: {len(vectors['vectors'])} (rejected={n_neg}, accepted/replay={n_pos}, other={n_other})")
print(f"  distinct codes used: {len(used_codes)} / {len(codes)} in catalog")
print(f"  distinct core events used: {len(used_events)} / {len(audit)} in catalog")
missing_positive = [p for p in ("P-01", "P-02", "P-03", "P-04", "P-05") if p not in seen_ids]
check(not missing_positive, f"missing M1 positive vectors: {missing_positive}")

print("\n== RESULT ==")
if errors:
    print(f"FAIL ({len(errors)} issue(s)):")
    for m in errors:
        print("  -", m)
    sys.exit(1)
print("PASS: 6/6 JSON valid; V-21a byte-identical; all codes/states/events resolve to v0.2 single source of truth.")
sys.exit(0)
