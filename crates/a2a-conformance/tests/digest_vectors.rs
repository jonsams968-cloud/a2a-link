use a2a_conformance::{ERROR_CATALOG, GOLDEN_V21A, TEST_VECTORS};
use a2a_crypto::{
    jcs_bytes, normalize_nfc, operation_digest, operation_digest_from_slice,
    operation_digest_from_value,
};
use a2a_protocol::{DecimalString, ErrorCode, OperationDigestInput};
use serde_json::{json, Value};

fn golden() -> Value {
    serde_json::from_str(GOLDEN_V21A).unwrap()
}

fn input() -> OperationDigestInput {
    serde_json::from_value(golden()["operation_digest_input"].clone()).unwrap()
}

fn assert_digest_input_invalid(value: Value) {
    let error = operation_digest_from_value(value).unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDigestInputInvalid);
}

#[test]
fn v21a_golden_is_byte_identical() {
    let golden = golden();
    let input = input();
    let jcs = jcs_bytes(&input.clone().normalized()).unwrap();
    assert_eq!(jcs.len(), 1457);
    assert_eq!(jcs, golden["jcs_utf8"].as_str().unwrap().as_bytes());
    assert_eq!(
        operation_digest(&input).unwrap(),
        golden["operation_digest"]
    );
    assert_eq!(
        golden["sha256_hex"],
        "921f4a1cc99388f4fea91c710bdc5d9df85d59b9e38091b637ef6112955774fb"
    );
}

#[test]
fn v21b_rejects_extra_fields_instead_of_ignoring_them() {
    let mut value = golden()["operation_digest_input"].clone();
    value["unexpected"] = json!(true);
    assert_digest_input_invalid(value);
}

#[test]
fn v21c_rejects_missing_fields_and_missing_explicit_null() {
    let mut missing = golden()["operation_digest_input"].clone();
    missing.as_object_mut().unwrap().remove("resource_org_id");
    assert_digest_input_invalid(missing);

    let mut missing_null = golden()["operation_digest_input"].clone();
    missing_null
        .as_object_mut()
        .unwrap()
        .remove("compensation_plan");
    assert_digest_input_invalid(missing_null);
}

#[test]
fn v21d_normalizes_only_decimal_strings_and_rejects_json_decimal_numbers() {
    assert_eq!(DecimalString::normalize("1.10").unwrap(), "1.1");
    assert_eq!(DecimalString::normalize("-0.00").unwrap(), "0");
    assert!(DecimalString::normalize("1e0").is_err());
    assert_eq!(DecimalString::new("1.10").unwrap().as_str(), "1.1");

    let mut numeric = golden()["operation_digest_input"].clone();
    numeric["normalized_constraints"]["max_cost"] = json!(1.10);
    assert_digest_input_invalid(numeric);

    let mut unsafe_integer = input();
    unsafe_integer.parameters = json!(9_007_199_254_740_992u64);
    assert_eq!(
        operation_digest(&unsafe_integer).unwrap_err().code(),
        ErrorCode::PolicyDigestInputInvalid
    );
}

#[test]
fn v21e_scopes_nfc_and_rejects_unknown_normalization_version() {
    assert_eq!(normalize_nfc("e\u{301}"), "é");
    let mut nfd = input();
    nfd.parameters = json!({"label": "e\u{301}"});
    let mut nfc = input();
    nfc.parameters = json!({"label": "é"});
    assert_ne!(
        operation_digest(&nfd).unwrap(),
        operation_digest(&nfc).unwrap()
    );

    let mut unsupported = input();
    unsupported.normalization_version = "unknown/v99".into();
    assert_eq!(
        operation_digest(&unsupported).unwrap_err().code(),
        ErrorCode::PolicyDigestInputInvalid
    );
}

#[test]
fn v21f_sorts_only_declared_unordered_arrays() {
    let base = input();
    let expected = operation_digest(&base).unwrap();
    let mut reordered = base.clone();
    reordered.normalized_constraints.regions.reverse();
    reordered
        .normalized_constraints
        .regions
        .push("eu-west".into());
    assert_eq!(operation_digest(&reordered).unwrap(), expected);

    let mut ordered = base;
    ordered.parameters = json!(["first", "second"]);
    let mut reordered_ordered = ordered.clone();
    reordered_ordered.parameters = json!(["second", "first"]);
    assert_ne!(
        operation_digest(&ordered).unwrap(),
        operation_digest(&reordered_ordered).unwrap()
    );
}

#[test]
fn v21g_external_authorization_fields_are_not_digest_inputs() {
    let digest = operation_digest(&input()).unwrap();
    let serialized = serde_json::to_string(&input()).unwrap();
    for excluded in [
        "message_id",
        "nonce",
        "capability_id",
        "approval_id",
        "policy_hash",
        "revocation_epoch",
        "issued_at",
        "signature",
    ] {
        assert!(
            !serialized.contains(&format!("\"{excluded}\"")),
            "digest unexpectedly contains {excluded}"
        );
    }
    let changed_external_context = json!({"operation": golden()["operation_digest_input"].clone(), "policy_hash": "sha256:new", "nonce": "different"});
    assert_eq!(
        operation_digest_from_value(changed_external_context["operation"].clone()).unwrap(),
        digest
    );
}

#[test]
fn v21h_rejects_wildcards_and_display_name_operations() {
    let mut wildcard = input();
    wildcard.resource = "a2a://org-b.example/ledger/*".into();
    assert_eq!(
        operation_digest(&wildcard).unwrap_err().code(),
        ErrorCode::PolicyDigestInputInvalid
    );

    let mut display_name = golden()["operation_digest_input"].clone();
    display_name["operation"] = json!("Commit ledger entry");
    assert_digest_input_invalid(display_name);
}

#[test]
fn strict_json_entry_rejects_nested_duplicate_keys() {
    let golden = golden();
    let canonical = golden["jcs_utf8"].as_str().unwrap();
    let duplicate = canonical.replacen(
        "\"entry_id\":\"entry-001\"",
        "\"entry_id\":\"first\",\"entry_id\":\"entry-001\"",
        1,
    );
    assert_eq!(
        operation_digest_from_slice(duplicate.as_bytes())
            .unwrap_err()
            .code(),
        ErrorCode::PolicyDigestInputInvalid
    );
    assert!(operation_digest_from_slice(canonical.as_bytes()).is_ok());
}

#[test]
fn digest_runtime_enforces_schema_boundaries() {
    let cases = [
        (|input: &mut OperationDigestInput| input.resource = "https://example.com/resource".into())
            as fn(&mut OperationDigestInput),
        |input| input.caller.key_epoch = 0,
        |input| input.normalized_constraints.max_effect_count = 0,
        |input| input.normalized_constraints.max_delegation_depth = 3,
        |input| input.normalized_constraints.rate_limit.count = 0,
        |input| input.normalized_constraints.rate_limit.window_seconds = 0,
    ];
    for invalidate in cases {
        let mut candidate = input();
        invalidate(&mut candidate);
        assert_eq!(
            operation_digest(&candidate).unwrap_err().code(),
            ErrorCode::PolicyDigestInputInvalid
        );
    }
}

#[test]
fn rust_error_enum_matches_the_frozen_catalog() {
    let catalog: Value = serde_json::from_str(ERROR_CATALOG).unwrap();
    let entries = catalog["codes"].as_array().unwrap();
    assert_eq!(entries.len(), ErrorCode::ALL.len());
    for entry in entries {
        let code = ErrorCode::from_code(entry["code"].as_str().unwrap()).unwrap();
        assert_eq!(code.retry_class().to_string(), entry["retry_class"]);
        assert_eq!(code.retryable(), entry["retry_class"] == "R");
    }
}

#[test]
fn v21_vectors_are_present_in_the_frozen_corpus() {
    let vectors: Value = serde_json::from_str(TEST_VECTORS).unwrap();
    let ids: Vec<_> = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    for expected in [
        "V-21a", "V-21b", "V-21c", "V-21d", "V-21e", "V-21f", "V-21g1", "V-21g2", "V-21h",
    ] {
        assert!(ids.contains(&expected), "missing {expected}");
    }
}
