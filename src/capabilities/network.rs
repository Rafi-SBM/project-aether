use std::{collections::BTreeMap, net::ToSocketAddrs, time::Duration};

use anyhow::{bail, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{net::TcpStream, time::timeout};

use crate::{
    capability::{Capability, CapabilityContext, CapabilityDescriptor},
    types::{ImpactPreview, Reversibility, RiskLevel, StepOutput},
};

const MAX_HOST_BYTES: usize = 253;
const MAX_RESULTS: usize = 64;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ResolveDns;
pub struct CheckConnectivity;

#[derive(Debug, Deserialize)]
struct ResolveArgs {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
}

fn default_port() -> u16 {
    0
}

#[derive(Debug, Deserialize)]
struct ConnectivityArgs {
    host: String,
    port: u16,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    2_000
}

fn validate_connectivity(args: &ConnectivityArgs) -> Result<()> {
    if args.host.is_empty() || args.host.len() > MAX_HOST_BYTES {
        bail!("host must be between 1 and {MAX_HOST_BYTES} bytes");
    }
    if args.host.chars().any(char::is_whitespace) {
        bail!("host must not contain whitespace");
    }
    if args.port == 0 {
        bail!("port must be between 1 and 65535");
    }
    if args.timeout_ms == 0 || args.timeout_ms > 10_000 {
        bail!("timeout_ms must be between 1 and 10000");
    }
    Ok(())
}

fn validate(args: &ResolveArgs) -> Result<()> {
    if args.host.is_empty() || args.host.len() > MAX_HOST_BYTES {
        bail!("host must be between 1 and {MAX_HOST_BYTES} bytes");
    }
    if args.host.chars().any(char::is_whitespace) {
        bail!("host must not contain whitespace");
    }
    Ok(())
}

#[async_trait]
impl Capability for ResolveDns {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "network.resolve_dns".into(),
            version: 1,
            description: "Resolve a host through the local system resolver".into(),
            permissions: vec!["network.resolve".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ResolveArgs = serde_json::from_value(arguments.clone())?;
        validate(&args)?;
        let mut estimated = BTreeMap::new();
        estimated.insert("max_results".into(), json!(MAX_RESULTS));
        estimated.insert("port".into(), json!(args.port));
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Resolve host {}", args.host),
            targets: vec![args.host],
            permissions: self.descriptor().permissions,
            estimated,
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ResolveArgs = serde_json::from_value(arguments.clone())?;
        validate(&args)?;
        let host = args.host.clone();
        let port = args.port;
        let resolution = tokio::task::spawn_blocking(move || {
            (host.as_str(), port).to_socket_addrs().map(|addresses| {
                addresses
                    .take(MAX_RESULTS)
                    .map(|address| address.to_string())
                    .collect::<Vec<_>>()
            })
        });
        let addresses = timeout(DNS_TIMEOUT, resolution)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "DNS resolution timed out after {} seconds",
                    DNS_TIMEOUT.as_secs()
                )
            })??
            .map_err(anyhow::Error::from)?;
        let mut output = StepOutput::empty();
        output.values.insert("host".into(), json!(args.host));
        output.values.insert("port".into(), json!(args.port));
        output.values.insert("addresses".into(), json!(addresses));
        Ok(output)
    }
}

#[async_trait]
impl Capability for CheckConnectivity {
    fn descriptor(&self) -> CapabilityDescriptor {
        CapabilityDescriptor {
            id: "network.check_connectivity".into(),
            version: 1,
            description: "Check TCP connectivity to an explicitly named endpoint".into(),
            permissions: vec!["network.connect".into()],
            platforms: vec!["linux".into(), "windows".into(), "macos".into()],
        }
    }

    async fn preview(&self, arguments: &Value) -> Result<ImpactPreview> {
        let args: ConnectivityArgs = serde_json::from_value(arguments.clone())?;
        validate_connectivity(&args)?;
        let mut estimated = BTreeMap::new();
        estimated.insert("timeout_ms".into(), json!(args.timeout_ms));
        Ok(ImpactPreview {
            capability: self.descriptor().id,
            risk: RiskLevel::Low,
            reversibility: Reversibility::Reversible,
            summary: format!("Check TCP connectivity to {}:{}", args.host, args.port),
            targets: vec![format!("{}:{}", args.host, args.port)],
            permissions: self.descriptor().permissions,
            estimated,
        })
    }

    async fn execute(
        &self,
        _context: &mut CapabilityContext<'_>,
        arguments: &Value,
    ) -> Result<StepOutput> {
        let args: ConnectivityArgs = serde_json::from_value(arguments.clone())?;
        validate_connectivity(&args)?;
        let endpoint = format!("{}:{}", args.host, args.port);
        let started = std::time::Instant::now();
        let result = timeout(
            Duration::from_millis(args.timeout_ms),
            TcpStream::connect(&endpoint),
        )
        .await;
        let reachable = matches!(result, Ok(Ok(_)));
        let mut output = StepOutput::empty();
        output.values.insert("host".into(), json!(args.host));
        output.values.insert("port".into(), json!(args.port));
        output.values.insert("reachable".into(), json!(reachable));
        output.values.insert(
            "elapsed_ms".into(),
            json!(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),
        );
        Ok(output)
    }
}
