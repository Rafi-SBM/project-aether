use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub protocol: String,
    pub local_address: String,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceInfo {
    pub pid: u32,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub resident_bytes: u64,
}

pub trait Platform: Send + Sync {
    fn name(&self) -> &'static str;
    fn list_processes(&self) -> Result<Vec<ProcessInfo>>;
    fn list_ports(&self) -> Result<Vec<PortInfo>>;
    fn inspect_resources(&self, pid: Option<u32>) -> Result<Vec<ResourceInfo>>;
}

pub struct UnsupportedPlatform;

impl Platform for UnsupportedPlatform {
    fn name(&self) -> &'static str {
        std::env::consts::OS
    }

    fn list_processes(&self) -> Result<Vec<ProcessInfo>> {
        #[cfg(unix)]
        {
            list_unix_processes()
        }
        #[cfg(windows)]
        {
            list_windows_processes()
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("native process inspection is unsupported on this platform")
        }
    }

    fn list_ports(&self) -> Result<Vec<PortInfo>> {
        #[cfg(unix)]
        {
            list_unix_ports()
        }
        #[cfg(windows)]
        {
            list_windows_ports()
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("native port inspection is unsupported on this platform")
        }
    }

    fn inspect_resources(&self, pid: Option<u32>) -> Result<Vec<ResourceInfo>> {
        #[cfg(unix)]
        {
            list_unix_resources(pid)
        }
        #[cfg(windows)]
        {
            list_windows_resources(pid)
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("native resource inspection is unsupported on this platform")
        }
    }
}

#[cfg(unix)]
fn list_unix_processes() -> Result<Vec<ProcessInfo>> {
    let output = std::process::Command::new("ps")
        .args(["-axo", "pid=,comm=,args="])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("ps exited unsuccessfully: {:?}", output.status.code());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut processes = Vec::new();
    for line in text.lines() {
        if let Some(info) = parse_unix_process_line(line) {
            processes.push(info);
        }
    }
    Ok(processes)
}

#[cfg(unix)]
fn list_unix_ports() -> Result<Vec<PortInfo>> {
    let output = std::process::Command::new("lsof")
        .args(["-nP", "-i", "-F", "pcn"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("lsof exited unsuccessfully: {:?}", output.status.code());
    }
    let mut pid = None;
    let mut process = None;
    let mut ports = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if let Some(value) = line.strip_prefix('p') {
            pid = value.parse().ok();
        } else if let Some(value) = line.strip_prefix('c') {
            process = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix('n') {
            let protocol = if value.contains("UDP") { "udp" } else { "tcp" };
            ports.push(PortInfo {
                protocol: protocol.into(),
                local_address: value.to_owned(),
                pid,
                process: process.clone(),
            });
        }
    }
    Ok(ports)
}

#[cfg(unix)]
fn list_unix_resources(pid: Option<u32>) -> Result<Vec<ResourceInfo>> {
    let output = std::process::Command::new("ps")
        .args(["-axo", "pid=,%cpu=,%mem=,rss="])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("ps exited unsuccessfully: {:?}", output.status.code());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_unix_resource_line)
        .filter(|info| pid.is_none_or(|wanted| wanted == info.pid))
        .collect())
}

#[cfg(unix)]
fn parse_unix_resource_line(line: &str) -> Option<ResourceInfo> {
    let mut fields = line.split_whitespace();
    Some(ResourceInfo {
        pid: fields.next()?.parse().ok()?,
        cpu_percent: fields.next()?.parse().ok()?,
        memory_percent: fields.next()?.parse().ok()?,
        resident_bytes: fields.next()?.parse::<u64>().ok()?.saturating_mul(1024),
    })
}

#[cfg(windows)]
fn list_windows_ports() -> Result<Vec<PortInfo>> {
    let output = std::process::Command::new("netstat")
        .args(["-ano"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("netstat exited unsuccessfully: {:?}", output.status.code());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_windows_port_line)
        .collect())
}

#[cfg(windows)]
fn parse_windows_port_line(line: &str) -> Option<PortInfo> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 4 || !matches!(fields[0], "TCP" | "UDP") {
        return None;
    }
    Some(PortInfo {
        protocol: fields[0].to_lowercase(),
        local_address: fields[1].into(),
        pid: fields.last()?.parse().ok(),
        process: None,
    })
}

#[cfg(windows)]
fn list_windows_resources(pid: Option<u32>) -> Result<Vec<ResourceInfo>> {
    let output = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("tasklist exited unsuccessfully: {:?}", output.status.code());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_windows_resource_line)
        .filter(|info| pid.is_none_or(|wanted| wanted == info.pid))
        .collect())
}

#[cfg(windows)]
fn parse_windows_resource_line(line: &str) -> Option<ResourceInfo> {
    let fields = line
        .trim()
        .split("\",\"")
        .map(|field| field.trim_matches('"'))
        .collect::<Vec<_>>();
    Some(ResourceInfo {
        pid: fields.get(1)?.parse().ok()?,
        cpu_percent: 0.0,
        memory_percent: 0.0,
        resident_bytes: parse_memory_kb(fields.get(4)?)?.saturating_mul(1024),
    })
}

#[cfg(windows)]
fn parse_memory_kb(value: &str) -> Option<u64> {
    value
        .replace(",", "")
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(unix)]
fn parse_unix_process_line(line: &str) -> Option<ProcessInfo> {
    let mut fields = line.split_whitespace();
    let pid = fields.next()?.parse().ok()?;
    let name = fields.next()?.to_owned();
    let command = fields.collect::<Vec<_>>().join(" ");
    Some(ProcessInfo {
        pid,
        name,
        command: (!command.is_empty()).then_some(command),
    })
}

#[cfg(windows)]
fn list_windows_processes() -> Result<Vec<ProcessInfo>> {
    let output = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("tasklist exited unsuccessfully: {:?}", output.status.code());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .filter_map(parse_windows_process_line)
        .collect())
}

#[cfg(windows)]
fn parse_windows_process_line(line: &str) -> Option<ProcessInfo> {
    let fields = line
        .trim()
        .split("\",\"")
        .map(|field| field.trim_matches('"'))
        .collect::<Vec<_>>();
    if fields.len() < 2 {
        return None;
    }
    Some(ProcessInfo {
        pid: fields[1].parse().ok()?,
        name: fields[0].to_owned(),
        command: None,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn parses_unix_process_line() {
        let info =
            super::parse_unix_process_line(" 42 /usr/bin/tool /usr/bin/tool --flag").unwrap();
        assert_eq!(info.pid, 42);
        assert_eq!(info.name, "/usr/bin/tool");
        assert_eq!(info.command.as_deref(), Some("/usr/bin/tool --flag"));
    }

    #[cfg(unix)]
    #[test]
    fn parses_unix_resource_line() {
        let info = super::parse_unix_resource_line(" 42 1.5 2.0 1024").unwrap();
        assert_eq!(info.pid, 42);
        assert_eq!(info.cpu_percent, 1.5);
        assert_eq!(info.resident_bytes, 1024 * 1024);
    }

    #[cfg(windows)]
    #[test]
    fn parses_windows_process_line() {
        let info =
            super::parse_windows_process_line("\"tool.exe\",\"42\",\"Console\",\"1\",\"1,024 K\"")
                .unwrap();
        assert_eq!(info.pid, 42);
        assert_eq!(info.name, "tool.exe");
    }
}
