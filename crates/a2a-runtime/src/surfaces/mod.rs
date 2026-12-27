//! Layer 3: Pluggable `SurfaceExecutor` abstraction and built-in surface
//! implementations (read-only file surface backed by external
//! `a2a-surface-worker`, and sandboxed local CLI agent surface).

pub mod agents;
pub mod approval;
pub mod compute;
pub mod executor;
pub mod files;

pub use executor::{
    SurfaceCallerContext, SurfaceDescriptorSpec, SurfaceExecutionRequest, SurfaceExecutor,
    SurfaceKind,
};
