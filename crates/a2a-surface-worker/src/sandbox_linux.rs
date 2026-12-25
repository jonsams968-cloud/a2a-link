use std::path::Path;

pub const DEFAULT_RLIMIT_AS_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_RLIMIT_CPU_SECS: u64 = 10;
pub const DEFAULT_RLIMIT_NOFILE: u64 = 64;

#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSandboxLimits {
    pub as_bytes: u64,
    pub cpu_secs: u64,
    pub nofile: u64,
}

impl Default for LinuxSandboxLimits {
    fn default() -> Self {
        Self {
            as_bytes: DEFAULT_RLIMIT_AS_BYTES,
            cpu_secs: DEFAULT_RLIMIT_CPU_SECS,
            nofile: DEFAULT_RLIMIT_NOFILE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockStatus {
    Reserved,
}

impl LandlockStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedLinuxLimits {
    pub as_bytes: u64,
    pub cpu_secs: u64,
    pub nofile: u64,
    pub landlock: LandlockStatus,
}

/// Apply irreversible Linux process resource limits (`RLIMIT_AS`, `RLIMIT_CPU`,
/// `RLIMIT_NOFILE`) and invoke the reserved Landlock confinement hook before
/// reading untrusted request bytes from stdin.
pub fn apply_sandbox_hardening(
    root: &Path,
    limits: &LinuxSandboxLimits,
) -> Result<AppliedLinuxLimits, String> {
    let as_bytes = set_hard_rlimit(libc::RLIMIT_AS, limits.as_bytes)
        .map_err(|error| format!("surface-worker: failed to apply RLIMIT_AS: {error}"))?;
    let cpu_secs = set_hard_rlimit(libc::RLIMIT_CPU, limits.cpu_secs)
        .map_err(|error| format!("surface-worker: failed to apply RLIMIT_CPU: {error}"))?;
    let nofile = set_hard_rlimit(libc::RLIMIT_NOFILE, limits.nofile)
        .map_err(|error| format!("surface-worker: failed to apply RLIMIT_NOFILE: {error}"))?;
    let landlock = apply_landlock_hook(root)?;
    Ok(AppliedLinuxLimits {
        as_bytes,
        cpu_secs,
        nofile,
        landlock,
    })
}

/// Reserved Landlock (`ABI >= 1`) hook for read-only confinement to `root`.
///
/// Keeping this hook separate from `RLIMIT_*` lets future kernels wire
/// `landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`
/// without altering the worker CLI or `SurfaceRuntime` contract.
fn apply_landlock_hook(_root: &Path) -> Result<LandlockStatus, String> {
    Ok(LandlockStatus::Reserved)
}

#[allow(unsafe_code)]
fn set_hard_rlimit(resource: RlimitResource, target: u64) -> Result<u64, std::io::Error> {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `current` is a valid, aligned stack `libc::rlimit` struct whose
    // pointer remains valid for the synchronous `getrlimit` call.
    let rc = unsafe { libc::getrlimit(resource, &mut current) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let clamped = libc::rlim_t::try_from(target)
        .unwrap_or(current.rlim_max)
        .min(current.rlim_max);
    let next = libc::rlimit {
        rlim_cur: clamped,
        rlim_max: clamped,
    };
    // SAFETY: `next` is a valid stack `libc::rlimit` with `rlim_cur == rlim_max <= current.rlim_max`,
    // so lowering both soft and hard caps requires no privileges and stays valid for the syscall.
    let rc = unsafe { libc::setrlimit(resource, &next) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(clamped as u64)
}
