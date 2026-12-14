use a2a_adapter::{
    effect_after_commit_failure, ensure_automatic_commit_supported, AdapterCapabilities,
    CommitRequest, DangerousAdapter, EffectQuery, FenceMode, PrepareRequest,
};
use a2a_adapter_postgres::LinearMemoryLedgerAdapter;
use a2a_protocol::{DispatchState, EffectState, ErrorCode, SideEffect};

fn prepare() -> PrepareRequest {
    PrepareRequest {
        resource_org_id: "org-b".into(),
        task_id: "task-1".into(),
        effect_id: "effect-1".into(),
        effect_idempotency_key: "idem-1".into(),
        capability_id: "cap-1".into(),
        approval_ids: vec!["approval-1".into()],
        fencing_token: 1,
        payload: b"payload".to_vec(),
        occurred_at: "2026-12-11T10:00:00Z".into(),
    }
}

#[tokio::test]
async fn query_and_commit_mirror_recovery_state_guards() {
    let adapter = LinearMemoryLedgerAdapter::new();
    let prepared = adapter.prepare(&prepare()).await.unwrap();
    assert_eq!(prepared.state, EffectState::CommitIntent);
    assert!(matches!(
        adapter.query_effect("org-b", "idem-1").await.unwrap(),
        EffectQuery::Unknown
    ));
    adapter
        .inject_effect_state(
            "org-b",
            "idem-1",
            EffectState::CommitUnknown,
            DispatchState::Unknown,
        )
        .await;
    assert!(matches!(
        adapter.query_effect("org-b", "idem-1").await.unwrap(),
        EffectQuery::Unknown
    ));
    let commit = CommitRequest {
        resource_org_id: "org-b".into(),
        effect_id: "effect-1".into(),
        effect_idempotency_key: "idem-1".into(),
        fencing_token: 1,
        occurred_at: "2026-12-11T10:00:00Z".into(),
    };
    assert_eq!(
        adapter.commit(&commit).await.unwrap_err().code,
        ErrorCode::RcptInvalidStateTransition
    );
    adapter
        .inject_effect_state(
            "org-b",
            "idem-1",
            EffectState::CommitIntent,
            DispatchState::NotDispatched,
        )
        .await;
    adapter.commit(&commit).await.unwrap();
    assert_eq!(
        adapter.commit(&commit).await.unwrap_err().code,
        ErrorCode::RcptInvalidStateTransition
    );
    adapter
        .inject_effect_state(
            "org-b",
            "idem-1",
            EffectState::NotCommitted,
            DispatchState::NotDispatched,
        )
        .await;
    assert!(matches!(
        adapter.query_effect("org-b", "idem-1").await.unwrap(),
        EffectQuery::NotCommitted
    ));
}

#[test]
fn dispatch_failure_exits_and_adapter_capabilities_fail_closed() {
    let base = a2a_protocol::EffectSnapshot {
        effect_id: "effect".into(),
        effect_idempotency_key: "idem".into(),
        state: EffectState::CommitIntent,
        dispatch_state: DispatchState::NotDispatched,
        fencing_token: Some(1),
        external_reference: None,
        attempt: 1,
        compensation_of_effect_id: None,
        committed_at: None,
    };
    let not_committed = effect_after_commit_failure(&base, ErrorCode::RcptFencingTokenStale);
    assert_eq!(not_committed.state, EffectState::NotCommitted);
    let mut dispatched = base;
    dispatched.dispatch_state = DispatchState::Dispatched;
    let unknown = effect_after_commit_failure(&dispatched, ErrorCode::RcptFencingTokenStale);
    assert_eq!(unknown.state, EffectState::CommitUnknown);
    assert_eq!(unknown.dispatch_state, DispatchState::Unknown);

    for capabilities in [
        AdapterCapabilities {
            fence_mode: FenceMode::None,
            supports_authoritative_query: true,
            supports_prepare: true,
            supports_compensation: true,
            side_effect: SideEffect::Compensatable,
        },
        AdapterCapabilities {
            fence_mode: FenceMode::NativeConditionalWrite,
            supports_authoritative_query: false,
            supports_prepare: true,
            supports_compensation: true,
            side_effect: SideEffect::Compensatable,
        },
    ] {
        assert_eq!(
            ensure_automatic_commit_supported(capabilities)
                .unwrap_err()
                .code,
            ErrorCode::RcptManualInterventionRequired
        );
    }
}
