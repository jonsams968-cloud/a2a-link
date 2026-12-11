#![forbid(unsafe_code)]

use a2a_adapter::{AdapterCapabilities, DangerousAdapter, FenceMode};
use a2a_protocol::SideEffect;

pub const REFERENCE_ADAPTER_NAME: &str = "postgres-native-fence-v1";

pub fn reference_capabilities() -> AdapterCapabilities {
    AdapterCapabilities {
        fence_mode: FenceMode::NativeConditionalWrite,
        supports_authoritative_query: true,
        supports_prepare: true,
        supports_compensation: true,
        side_effect: SideEffect::Compensatable,
    }
}

pub fn assert_automatic_commit_supported(adapter: &dyn DangerousAdapter) -> bool {
    let capabilities = adapter.capabilities();
    capabilities.fence_mode == FenceMode::NativeConditionalWrite
        && capabilities.supports_authoritative_query
}
