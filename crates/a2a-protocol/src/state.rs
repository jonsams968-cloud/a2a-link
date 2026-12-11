use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Offered,
    Accepted,
    Rejected,
    WaitingApproval,
    Prepared,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Expired,
    Compensating,
    Compensated,
    ManualRequired,
}

impl TaskState {
    pub fn can_transition(self, next: Self) -> bool {
        use TaskState::*;
        match self {
            Offered => matches!(next, Accepted | Rejected | Cancelled | Expired),
            Accepted => matches!(
                next,
                WaitingApproval | Prepared | Running | Cancelled | Expired
            ),
            WaitingApproval => matches!(next, Prepared | Rejected | Cancelled | Expired),
            Prepared => matches!(next, Running | Failed | Cancelled | Expired),
            Running => matches!(
                next,
                WaitingApproval | Succeeded | Failed | Cancelled | Expired | ManualRequired
            ),
            Succeeded | Failed => matches!(next, Compensating | ManualRequired),
            Compensating => matches!(next, Compensated | ManualRequired | Failed),
            ManualRequired => matches!(next, Succeeded | Failed | Cancelled | Compensated),
            Rejected | Cancelled | Expired | Compensated => false,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Cancelled | Self::Expired | Self::Compensated
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectState {
    Prepared,
    CommitIntent,
    CommitUnknown,
    NotCommitted,
    Committed,
    Compensating,
    Compensated,
    CompensationFailed,
    ManualRequired,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchState {
    NotDispatched,
    Dispatched,
    Unknown,
}

impl EffectState {
    pub fn can_transition(self, next: Self) -> bool {
        use EffectState::*;
        match self {
            Prepared => matches!(next, CommitIntent | Cancelled),
            CommitIntent => matches!(next, Committed | NotCommitted | CommitUnknown),
            CommitUnknown => matches!(
                next,
                CommitUnknown | Committed | NotCommitted | ManualRequired
            ),
            Committed => matches!(next, Compensating),
            Compensating => matches!(
                next,
                Compensating | Compensated | CompensationFailed | ManualRequired
            ),
            CompensationFailed => matches!(next, Compensating | ManualRequired),
            ManualRequired => matches!(next, Committed | NotCommitted | Compensated),
            NotCommitted | Compensated | Cancelled => false,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::NotCommitted | Self::Compensated | Self::Cancelled
        )
    }

    pub fn after_fence_rejection(dispatch: DispatchState) -> Self {
        match dispatch {
            DispatchState::NotDispatched => Self::NotCommitted,
            DispatchState::Dispatched | DispatchState::Unknown => Self::CommitUnknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationState {
    NotApplicable,
    Pending,
    Confirmed,
    Disputed,
}

impl ReconciliationState {
    pub fn can_transition(self, next: Self) -> bool {
        use ReconciliationState::*;
        match self {
            NotApplicable => next == Pending,
            Pending => matches!(next, Confirmed | Disputed),
            Disputed => matches!(next, Pending | Confirmed),
            Confirmed => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_and_effect_states_are_independent() {
        assert!(TaskState::Running.can_transition(TaskState::Succeeded));
        assert!(TaskState::Succeeded.can_transition(TaskState::Compensating));
        assert!(!TaskState::Succeeded.can_transition(TaskState::Failed));
        assert!(EffectState::Committed.can_transition(EffectState::Compensating));
        assert!(!EffectState::Committed.can_transition(EffectState::NotCommitted));
    }

    #[test]
    fn stale_fence_has_a_dispatch_aware_exit() {
        assert_eq!(
            EffectState::after_fence_rejection(DispatchState::NotDispatched),
            EffectState::NotCommitted
        );
        assert_eq!(
            EffectState::after_fence_rejection(DispatchState::Dispatched),
            EffectState::CommitUnknown
        );
        assert_eq!(
            EffectState::after_fence_rejection(DispatchState::Unknown),
            EffectState::CommitUnknown
        );
    }

    #[test]
    fn unknown_commit_cannot_compensate_or_reopen() {
        assert!(!EffectState::CommitUnknown.can_transition(EffectState::Compensating));
        assert!(!EffectState::CommitUnknown.can_transition(EffectState::CommitIntent));
        assert!(EffectState::CommitUnknown.can_transition(EffectState::ManualRequired));
    }

    #[test]
    fn reconciliation_does_not_rewrite_effect_fact() {
        assert!(ReconciliationState::Pending.can_transition(ReconciliationState::Disputed));
        assert!(ReconciliationState::Disputed.can_transition(ReconciliationState::Confirmed));
        assert!(!ReconciliationState::Confirmed.can_transition(ReconciliationState::Pending));
    }
}
