//! `CapabilityCard` → A2A Agent Card compatibility export.
//!
//! The A2A Agent Card is a *discovery* document only. It is intentionally a
//! projection of a signed [`CapabilityCard`] and never an execution
//! authorization: execution still requires a fresh `CapabilityGrant` bound to
//! the exact operation digest. Every export carries `discovery_only = true` and
//! an explicit notice so downstream agents cannot mistake it for a grant.

use crate::{
    Action, CapabilityCard, EndpointRef, RiskClass, SideEffect, SurfaceDescriptor, SurfaceMode,
    SPEC_PACKAGE_VERSION,
};
use serde::{Deserialize, Serialize};

/// The A2A Agent Card discovery contract, with an `x-a2a-link` extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentCard {
    pub name: String,
    pub description: String,
    pub url: String,
    pub version: String,
    pub capabilities: A2aAgentCapabilities,
    pub skills: Vec<A2aAgentSkill>,
    pub default_input_modes: Vec<String>,
    pub default_output_modes: Vec<String>,
    #[serde(rename = "x-a2a-link")]
    pub x_a2a_link: A2aLinkExtension,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentCapabilities {
    pub streaming: bool,
    pub push_notifications: bool,
    pub state_transition_history: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub examples: Vec<String>,
    pub input_modes: Vec<String>,
    pub output_modes: Vec<String>,
}

/// A2A-Link discovery metadata. `discovery_only` is always `true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aLinkExtension {
    pub capability_id: String,
    pub network_id: String,
    pub resource: String,
    pub provider: EndpointRef,
    pub actions: Vec<Action>,
    pub risk_class: RiskClass,
    pub side_effect: SideEffect,
    pub requires_human_approval: bool,
    pub supports_authoritative_query: bool,
    pub lease_epoch: u64,
    pub lease_expires_at: String,
    pub provider_key_id: String,
    pub discovery_only: bool,
    pub notice: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface: Option<A2aSurfaceExtension>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agents: Option<A2aAgentSurfaceExtension>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compute: Option<A2aComputeSurfaceExtension>,
}

/// Discovery-only projection of a verified [`SurfaceDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aSurfaceExtension {
    pub spec_version: String,
    pub descriptor_id: String,
    pub org_id: String,
    pub resource: String,
    pub mode: SurfaceMode,
    pub max_output_bytes: u64,
    pub timeout_ms: u64,
    pub discovery_only: bool,
    pub notice: String,
}

/// Discovery-only projection of allowlisted local CLI agents on a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentSurfaceExtension {
    pub selected_agents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<String>,
    pub discovery_only: bool,
    pub notice: String,
}

/// Discovery-only typed parameter schema for a whitelisted compute job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aComputeParamDiscovery {
    pub name: String,
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Discovery-only metadata for a locally registered compute/GPU job template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aComputeJobDiscovery {
    pub id: String,
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub approval_policy: String,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<A2aComputeParamDiscovery>,
}

/// Discovery-only projection of allowlisted local compute/GPU job templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aComputeSurfaceExtension {
    pub jobs: Vec<A2aComputeJobDiscovery>,
    pub discovery_only: bool,
    pub notice: String,
}

/// Human-readable warning attached to every exported card.
pub const DISCOVERY_ONLY_NOTICE: &str =
    "Discovery card only: it is not an execution grant and cannot authorize an effect. \
     Execution requires a freshly signed CapabilityGrant bound to the exact operation digest.";

impl A2aAgentCard {
    /// Project a signed `CapabilityCard` into an A2A Agent Card view.
    pub fn from_capability_card(card: &CapabilityCard) -> Self {
        let skills = card
            .actions
            .iter()
            .map(|action| A2aAgentSkill {
                id: action_id(*action).into(),
                name: format!("{} {}", action_id(*action), card.resource),
                description: format!(
                    "{} on {} (risk {:?}, side effect {:?})",
                    action_id(*action),
                    card.resource,
                    card.risk_class,
                    card.side_effect
                ),
                tags: vec![
                    format!("risk:{:?}", card.risk_class),
                    format!("side-effect:{:?}", card.side_effect),
                ],
                examples: vec![format!(
                    "{{\"capability\":\"{}\",\"resource\":\"{}\"}}",
                    card.card_id, card.resource
                )],
                input_modes: vec!["application/json".into()],
                output_modes: vec!["application/json".into()],
            })
            .collect();
        Self {
            name: format!("{} ({})", card.resource, card.provider.harness_id),
            description: format!(
                "A2A-Link capability {} for resource {}. {}",
                card.card_id, card.resource, DISCOVERY_ONLY_NOTICE
            ),
            url: card.endpoint.clone(),
            version: SPEC_PACKAGE_VERSION.into(),
            capabilities: A2aAgentCapabilities {
                streaming: false,
                push_notifications: false,
                state_transition_history: true,
            },
            skills,
            default_input_modes: vec!["application/json".into()],
            default_output_modes: vec!["application/json".into()],
            x_a2a_link: A2aLinkExtension {
                capability_id: card.card_id.clone(),
                network_id: card.network_id.clone(),
                resource: card.resource.clone(),
                provider: card.provider.clone(),
                actions: card.actions.clone(),
                risk_class: card.risk_class,
                side_effect: card.side_effect,
                requires_human_approval: card.requires_human_approval,
                supports_authoritative_query: card.supports_authoritative_query,
                lease_epoch: card.lease.lease_epoch,
                lease_expires_at: card.lease.expires_at.clone(),
                provider_key_id: card.provider_key_id.clone(),
                discovery_only: true,
                notice: DISCOVERY_ONLY_NOTICE.into(),
                surface: None,
                agents: None,
                compute: None,
            },
        }
    }

    /// Attach discovery-only local CLI agent allowlist metadata.
    pub fn with_agent_surface(
        mut self,
        selected_agents: Vec<String>,
        default_agent: Option<String>,
    ) -> Self {
        if !selected_agents.is_empty() {
            self.x_a2a_link.agents = Some(A2aAgentSurfaceExtension {
                selected_agents,
                default_agent,
                discovery_only: true,
                notice: "Agent surface metadata is discovery-only; execution still requires a freshly signed CapabilityGrant.".into(),
            });
        }
        self
    }

    /// Attach discovery-only local compute/GPU job template metadata.
    pub fn with_compute_surface(mut self, jobs: Vec<A2aComputeJobDiscovery>) -> Self {
        if !jobs.is_empty() {
            self.x_a2a_link.compute = Some(A2aComputeSurfaceExtension {
                jobs,
                discovery_only: true,
                notice: "Compute surface metadata is discovery-only; execution still requires a freshly signed CapabilityGrant and any configured approval gate.".into(),
            });
        }
        self
    }

    /// Project a signed capability card and optionally link a verified surface
    /// descriptor by its `(network_id, org_id, resource)` join key.
    pub fn from_capability_card_with_surface(
        card: &CapabilityCard,
        surface: Option<&SurfaceDescriptor>,
    ) -> Self {
        let mut view = Self::from_capability_card(card);
        if let Some(descriptor) = surface.filter(|descriptor| descriptor.matches_card(card)) {
            view.x_a2a_link.surface = Some(A2aSurfaceExtension {
                spec_version: descriptor.spec_version.clone(),
                descriptor_id: descriptor.descriptor_id.clone(),
                org_id: descriptor.org_id.clone(),
                resource: descriptor.resource.clone(),
                mode: descriptor.mode,
                max_output_bytes: descriptor.max_output_bytes,
                timeout_ms: descriptor.timeout_ms,
                discovery_only: true,
                notice: "Surface descriptor is discovery-only metadata; execution still requires a freshly signed CapabilityGrant.".into(),
            });
        }
        view
    }
}

fn action_id(action: Action) -> &'static str {
    match action {
        Action::Read => "resource.read",
        Action::Prepare => "resource.prepare",
        Action::Commit => "resource.commit",
        Action::Compensate => "resource.compensate",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CapabilityLease, FenceMode, Signature};

    fn card() -> CapabilityCard {
        CapabilityCard {
            record_type: "CapabilityCard".into(),
            card_id: "cap-demo".into(),
            network_id: "net-1".into(),
            provider: EndpointRef {
                org_id: "org-b".into(),
                harness_id: "harness-b".into(),
                instance_id: "instance-b".into(),
            },
            resource: "a2a://org-b.example/ledger".into(),
            actions: vec![Action::Read],
            input_schema_hash: "sha256:in".into(),
            output_schema_hash: "sha256:out".into(),
            risk_class: RiskClass::A,
            side_effect: SideEffect::None,
            supports_prepare: false,
            supports_compensation: false,
            requires_human_approval: false,
            fence_mode: FenceMode::None,
            supports_authoritative_query: false,
            endpoint: "a2a://org-b.example".into(),
            lease: CapabilityLease {
                issued_at: "2026-12-14T00:00:00Z".into(),
                expires_at: "2026-12-15T00:00:00Z".into(),
                lease_epoch: 3,
            },
            provider_key_id: "org-b-root".into(),
            card_signature: Signature {
                key_id: "org-b-root".into(),
                algorithm: "Ed25519".into(),
                value: "sig".into(),
            },
        }
    }

    #[test]
    fn agent_card_projects_discovery_fields_and_never_claims_a_grant() {
        let view = A2aAgentCard::from_capability_card(&card());
        assert_eq!(view.url, "a2a://org-b.example");
        assert_eq!(view.x_a2a_link.capability_id, "cap-demo");
        assert_eq!(view.x_a2a_link.risk_class, RiskClass::A);
        assert_eq!(view.x_a2a_link.lease_epoch, 3);
        assert!(view.x_a2a_link.discovery_only);
        assert!(view.description.contains("not an execution grant"));
        assert_eq!(view.skills.len(), 1);
        assert_eq!(view.skills[0].id, "resource.read");
        assert!(view.skills[0].tags.iter().any(|tag| tag == "risk:A"));

        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["x-a2a-link"]["discoveryOnly"], true);
        assert_eq!(json["defaultInputModes"][0], "application/json");
        assert_eq!(
            json["x-a2a-link"]["notice"],
            serde_json::Value::String(DISCOVERY_ONLY_NOTICE.into())
        );
    }

    #[test]
    fn agent_card_maps_every_action_to_a_skill() {
        let mut card = card();
        card.actions = vec![
            Action::Read,
            Action::Prepare,
            Action::Commit,
            Action::Compensate,
        ];
        let view = A2aAgentCard::from_capability_card(&card);
        let ids: Vec<_> = view.skills.iter().map(|skill| skill.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "resource.read",
                "resource.prepare",
                "resource.commit",
                "resource.compensate"
            ]
        );
        assert_eq!(view.x_a2a_link.actions, card.actions);
    }

    #[test]
    fn agent_card_projects_compute_surface_as_discovery_only() {
        let view = A2aAgentCard::from_capability_card(&card()).with_compute_surface(vec![
            A2aComputeJobDiscovery {
                id: "infer-mock".into(),
                device: "gpu".into(),
                device_label: Some("cuda:0".into()),
                approval_policy: "require_approval".into(),
                timeout_ms: 5_000,
                max_output_bytes: 65_536,
                description: Some("Mock inference job".into()),
                parameters: vec![A2aComputeParamDiscovery {
                    name: "steps".into(),
                    param_type: "integer".into(),
                    required: true,
                    description: None,
                }],
            },
        ]);
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["x-a2a-link"]["compute"]["discoveryOnly"], true);
        assert_eq!(json["x-a2a-link"]["compute"]["jobs"][0]["id"], "infer-mock");
        assert_eq!(
            json["x-a2a-link"]["compute"]["jobs"][0]["approvalPolicy"],
            "require_approval"
        );
    }
}
