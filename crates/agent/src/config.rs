//! Agent configuration loaded from `config.toml`.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Top-level agent configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct AgentConfig {
    pub target: TargetConfig,
    pub tls: TlsConfig,
    pub agent: AgentSection,
    #[serde(default)]
    pub connection: ConnectionConfig,
}

/// Server address and ports.
#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfig {
    pub server: String,
    #[serde(default = "default_ad_port")]
    pub ad_port: u16,
    #[serde(default = "default_dhcp_port")]
    pub dhcp_port: u16,
}

/// TLS certificate paths.
#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

/// Agent behaviour settings.
#[derive(Debug, Clone, Deserialize)]
pub struct AgentSection {
    #[serde(default = "default_mode")]
    pub mode: AgentMode,
    pub hostname: Option<String>,
    #[serde(default = "default_buffer_size")]
    pub buffer_size: usize,
    /// Persistent local queue. Defaults to a sibling of the configuration file.
    pub queue_path: Option<PathBuf>,
    /// Optional local Windows DHCP audit directory. Default to the Event Log.
    pub dhcp_audit_dir: Option<PathBuf>,
    /// Only accounts explicitly verified by the operator are eligible for aliasing.
    #[serde(default)]
    pub ad_aliases: Vec<AdAlias>,
}

/// One verified short account name and its UPN realm, with an optional NetBIOS domain.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdAlias {
    pub account: String,
    pub domain: String,
    pub netbios: Option<String>,
}

impl AgentSection {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (1..=crate::transport::buffer::MAX_EVENTS).contains(&self.buffer_size),
            "buffer_size outside 1..1024"
        );
        if let Some(dir) = &self.dhcp_audit_dir {
            anyhow::ensure!(dir.is_absolute(), "dhcp_audit_dir must be an absolute path");
        }
        if let Some(path) = &self.queue_path {
            anyhow::ensure!(
                path.is_absolute() && path.file_name().is_some(),
                "queue_path must be an absolute file path"
            );
        }
        let mut names = HashSet::new();
        for alias in &self.ad_aliases {
            let account = &alias.account;
            anyhow::ensure!(
                !account.is_empty()
                    && account != "-"
                    && account.trim() == account
                    && !account.contains(['@', '\\', '/'])
                    && !account.chars().any(char::is_control),
                "ad_aliases.account must be an unqualified account name"
            );
            let valid_label = |s: &str| {
                (1..=63).contains(&s.len())
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            };
            anyhow::ensure!(
                alias.domain.len() <= 253
                    && alias.domain.contains('.')
                    && alias.domain.split('.').all(valid_label),
                "ad_aliases.domain must be a fully qualified DNS domain"
            );
            if let Some(netbios) = &alias.netbios {
                anyhow::ensure!(
                    netbios.len() <= 15 && valid_label(netbios),
                    "invalid ad_aliases.netbios"
                );
            }
            for domain in std::iter::once(&alias.domain).chain(&alias.netbios) {
                anyhow::ensure!(
                    names.insert((account.to_ascii_lowercase(), domain.to_ascii_lowercase())),
                    "ambiguous account/domain in ad_aliases"
                );
            }
        }
        Ok(())
    }
}

/// Connection resilience settings.
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectionConfig {
    #[serde(default = "default_reconnect_secs")]
    pub reconnect_interval_secs: u64,
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_secs: u64,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            reconnect_interval_secs: default_reconnect_secs(),
            keepalive_secs: default_keepalive_secs(),
        }
    }
}

/// Operating mode of the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentMode {
    Ad,
    Dhcp,
    Both,
}

/// Loads and parses agent configuration from a TOML file.
///
/// Parameters: `path` - filesystem path to config.toml.
/// Returns: parsed `AgentConfig` or an error.
pub fn load_config(path: &Path) -> Result<AgentConfig> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("reading config file: {}", path.display()))?;
    let config: AgentConfig = toml::from_str(&contents).with_context(|| "parsing config.toml")?;
    config.agent.validate()?;
    anyhow::ensure!(
        (1..=60).contains(&config.connection.reconnect_interval_secs),
        "reconnect interval outside 1..60 seconds"
    );
    rustls::pki_types::ServerName::try_from(config.target.server.clone())
        .context("invalid target server")?;
    Ok(config)
}

/// Returns the system hostname or a fallback.
///
/// Parameters: `override_name` - optional user-configured hostname.
/// Returns: resolved hostname string.
pub fn resolve_hostname(override_name: Option<&str>) -> String {
    if let Some(name) = override_name {
        return name.to_string();
    }
    hostname::get()
        .ok()
        .and_then(|os| os.into_string().ok())
        .unwrap_or_else(|| "unknown".to_string())
}

fn default_ad_port() -> u16 {
    5615
}
fn default_dhcp_port() -> u16 {
    5617
}
fn default_mode() -> AgentMode {
    AgentMode::Ad
}
fn default_buffer_size() -> usize {
    1000
}
fn default_reconnect_secs() -> u64 {
    5
}
fn default_keepalive_secs() -> u64 {
    30
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_sources_default_off_and_audit_directory_must_be_absolute() {
        let mut section: AgentSection = toml::from_str("").unwrap();
        assert!(section.ad_aliases.is_empty() && section.dhcp_audit_dir.is_none());
        section.validate().unwrap();
        section.dhcp_audit_dir = Some(PathBuf::from("relative/dhcp"));
        assert!(section.validate().is_err());
        section.dhcp_audit_dir = Some(std::env::temp_dir());
        section.validate().unwrap();
    }

    #[test]
    fn reject_ambiguous_or_unqualified_domain_mappings() {
        let mut section: AgentSection = toml::from_str(
            r#"
            [[ad_aliases]]
            account = "alexdoe"
            domain = "EXAMPLE.TEST"
            netbios = "EXAMPLE"
        "#,
        )
        .unwrap();
        section.validate().unwrap();
        let mut second = section.ad_aliases[0].clone();
        second.account = "AlexDoe".into();
        second.domain = "other.test".into();
        second.netbios = Some("example".into());
        section.ad_aliases.push(second);
        assert!(section.validate().is_err());
        section.ad_aliases[1].netbios = None;
        section.validate().unwrap();
        section.ad_aliases[1].domain = "example.test".into();
        assert!(section.validate().is_err());
        section.ad_aliases[1].domain = "OTHER".into();
        assert!(section.validate().is_err());
    }
}
