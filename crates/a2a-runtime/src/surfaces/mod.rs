//! Layer 3: Pluggable `SurfaceExecutor` abstraction and built-in surface
//! implementations (read-only data surface backed by external
//! `a2a-surface-worker`, local CLI agent surface, universal controlled agent
//! surface with local egress policy proxy, high-speed transfer surface, local
//! storage drop surface, controlled compute surface, and async job engine).

pub mod agents;
pub mod approval;
pub mod async_jobs;
pub mod compute;
pub mod egress_proxy;
pub mod executor;
pub mod files;
pub mod guardrails;
pub mod storage_drop;
pub mod transfer;

pub use executor::{
    SurfaceCallerContext, SurfaceDescriptorSpec, SurfaceExecutionRequest, SurfaceExecutor,
    SurfaceKind,
};
