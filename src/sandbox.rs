use std::process::Stdio;

use anyhow::Result;
use tokio::process::{Child, Command};

#[derive(Debug, Clone)]
pub struct SandboxProfile {
    pub memory_limit_bytes: Option<u64>,
    pub timeout_seconds: u64,
    pub network_disabled: bool,
    pub process_limit: Option<u32>,
}

pub trait SandboxBackend: Send + Sync {
    fn level(&self) -> &'static str;
    fn configure(&self, command: &mut Command, profile: &SandboxProfile) -> Result<()>;

    fn supports_untrusted_code(&self) -> bool {
        self.level() == "A" || self.level() == "B"
    }
}

pub struct PortableRestrictedBackend;

impl SandboxBackend for PortableRestrictedBackend {
    fn level(&self) -> &'static str {
        "C"
    }

    fn configure(&self, command: &mut Command, profile: &SandboxProfile) -> Result<()> {
        if profile.memory_limit_bytes.is_some() || profile.process_limit.is_some() {
            anyhow::bail!("sandbox backend level C cannot enforce memory or process limits");
        }
        command.stdin(Stdio::null());
        command.kill_on_drop(true);
        Ok(())
    }
}

pub async fn spawn(
    backend: &dyn SandboxBackend,
    mut command: Command,
    profile: &SandboxProfile,
) -> Result<Child> {
    if profile.network_disabled && backend.level() == "C" {
        // Level C cannot enforce network isolation; callers must not mistake
        // the policy flag for a kernel guarantee.
        anyhow::bail!("sandbox backend level C cannot guarantee network isolation");
    }
    backend.configure(&mut command, profile)?;
    Ok(command.spawn()?)
}

#[cfg(test)]
mod tests {
    use super::{PortableRestrictedBackend, SandboxBackend, SandboxProfile};
    use tokio::process::Command;

    fn profile() -> SandboxProfile {
        SandboxProfile {
            memory_limit_bytes: None,
            timeout_seconds: 30,
            network_disabled: false,
            process_limit: None,
        }
    }

    #[test]
    fn level_c_rejects_unsupported_resource_limits() {
        let backend = PortableRestrictedBackend;
        let mut command = Command::new("true");
        assert!(backend.configure(&mut command, &profile()).is_ok());
        let mut limited = profile();
        limited.memory_limit_bytes = Some(1024);
        assert!(backend.configure(&mut command, &limited).is_err());
        let mut limited = profile();
        limited.process_limit = Some(1);
        assert!(backend.configure(&mut command, &limited).is_err());
    }
}
