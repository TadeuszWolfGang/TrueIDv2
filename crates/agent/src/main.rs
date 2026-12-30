//! TrueID Agent — Windows Event Log collector with TCP+TLS transport.
//!
//! Subcommands:
//!   install    Register as a Windows Service
//!   uninstall  Remove the Windows Service
//!   run        Run interactively (console / debug mode)

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use net_identity_agent::config::{self, resolve_hostname, AgentMode};
use net_identity_agent::transport::{syslog, tls_sender, tls_sender::SenderStats};
use net_identity_agent::{heartbeat, service, tls};
use net_identity_agent::{spool::Spool, transport::buffer::Frame};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
use net_identity_agent::collector::{self, ad_events, dhcp_events};

#[derive(Parser)]
#[command(name = "net-identity-agent", version, about = "TrueID Identity Agent")]
struct Cli {
    /// Path to config.toml.
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Register as a Windows Service.
    Install,
    /// Remove the Windows Service.
    Uninstall,
    /// Run under Windows Service Control Manager.
    #[command(hide = true)]
    Service,
    /// Run interactively (debug / console mode).
    Run {
        /// Print parsed events to stdout instead of sending over TLS.
        #[arg(long)]
        dry_run: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();
    // rustls 0.23 requires an explicit process-wide crypto provider selection
    // when auto-detection is not available from enabled crate features.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();

    match cli.command {
        Commands::Install => {
            // Write directly to stderr so unattended installs and filtered logging
            // still display the notice before any Service Control Manager change.
            eprintln!(
                "WARNING: administrator privileges required. Registers TrueIDAgent with automatic \
                 startup as LocalSystem. When started it collects configured AD/DHCP observations \
                 and sends them via mTLS to the configured engine. Protect the executable, \
                 credentials, config ({}) and queue ({} unless agent.queue_path is set). \
                 Stop the service before uninstall. Files, keys and queued events are retained.",
                cli.config.display(),
                cli.config.with_extension("queue.sqlite3").display()
            );
            service::install(&cli.config)?;
        }
        Commands::Uninstall => service::uninstall()?,
        Commands::Service => service::run(&cli.config)?,
        Commands::Run { dry_run } => run_agent(&cli.config, dry_run).await?,
    }

    Ok(())
}

/// Main agent loop — loads config, connects TLS, subscribes to events.
///
/// Parameters: `config_path` - path to config.toml, `dry_run` - print only.
/// Returns: `Ok(())` on clean shutdown or an error.
async fn run_agent(config_path: &Path, dry_run: bool) -> Result<()> {
    let cfg = config::load_config(config_path)?;
    let hostname = resolve_hostname(cfg.agent.hostname.as_deref());
    info!(hostname = %hostname, mode = ?cfg.agent.mode, "Starting agent");

    if dry_run {
        info!("Dry-run mode — events will be printed, not sent");
        return run_dry(cfg, &hostname).await;
    }

    // Build TLS connector.
    let connector = tls::config::build_tls_connector(
        &cfg.tls.ca_cert,
        &cfg.tls.client_cert,
        &cfg.tls.client_key,
    )?;

    let stats = Arc::new(SenderStats::new(cfg.agent.buffer_size));
    let path = cfg
        .agent
        .queue_path
        .clone()
        .unwrap_or_else(|| config_path.with_extension("queue.sqlite3"));
    let scope = serde_json::to_string(&(
        &hostname,
        &cfg.target.server,
        cfg.target.ad_port,
        cfg.target.dhcp_port,
        format!("{:?}", cfg.agent.mode),
        &cfg.agent.dhcp_audit_dir,
    ))?;
    let spool = Spool::open(&path, &scope).await?;
    let restored = spool.pending().await?;
    #[cfg(windows)]
    let watermark = spool.watermark().await?;
    anyhow::ensure!(
        restored.len() <= cfg.agent.buffer_size,
        "queue has {} pending events, restore the previous buffer_size until drained",
        restored.len()
    );
    info!(queue=%path.display(),restored=restored.len(),"Opened durable agent queue");
    let mut tasks = tokio::task::JoinSet::<Result<()>>::new();
    let mut sender = |port| {
        let (tx, rx) = mpsc::channel(cfg.agent.buffer_size);
        tasks.spawn(tls_sender::run_sender(
            connector.clone(),
            cfg.target.server.clone(),
            port,
            rx,
            cfg.connection.reconnect_interval_secs,
            Some(spool.clone()),
        ));
        tx
    };
    let ad_tx = (cfg.agent.mode != AgentMode::Dhcp).then(|| sender(cfg.target.ad_port));
    let dhcp_tx = (cfg.agent.mode != AgentMode::Ad).then(|| sender(cfg.target.dhcp_port));

    // Queue older deliveries before letting either source advance its cursor.
    for (feed, message) in restored {
        let tx = if feed == "ad" { &ad_tx } else { &dhcp_tx };
        let ticket = stats.try_admit().context("missing replay capacity")?;
        tx.as_ref()
            .context("disabled feed has pending deliveries")?
            .send(Frame::observation(message, ticket))
            .await
            .context("replay channel closed")?;
    }

    #[cfg(windows)]
    let mut subscriptions = Vec::new();
    #[cfg(windows)]
    let startup:Result<()> = async {
        for (feed, channel, query, tx) in [
            (
                "ad",
                "Security",
                r#"<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4768 or EventID=4769 or EventID=4770 or EventID=4624 or EventID=4625)]]</Select></Query></QueryList>"#,
                ad_tx.as_ref(),
            ),
            (
                "dhcp",
                "Microsoft-Windows-DHCP-Server/Operational",
                r#"<QueryList><Query Id="0" Path="Microsoft-Windows-DHCP-Server/Operational"><Select Path="Microsoft-Windows-DHCP-Server/Operational">*[System[(EventID=10 or EventID=11 or EventID=12 or EventID=15)]]</Select></Query></QueryList>"#,
                dhcp_tx.as_ref(),
            ),
        ] {
            let Some(tx) = tx else { continue };
            if feed == "dhcp" {
                if let Some(dir) = &cfg.agent.dhcp_audit_dir {
                    let reader = collector::dhcp_audit::start(
                        dir.clone(),
                        hostname.clone(),
                        tx.clone(),
                        stats.clone(),
                        spool.clone(),
                    )
                    .await?;
                    tasks.spawn(async move {
                        reader.await?;
                        anyhow::bail!("DHCP audit reader stopped unexpectedly")
                    });
                    continue;
                }
            }
            let bookmark = match spool.cursor(channel).await? {
                Some(cursor) => String::from_utf8(cursor)?,
                None => {
                    let initial = collector::evtlog::latest_bookmark(channel, query)?;
                    spool.stage(feed, channel, initial.as_bytes(), &[]).await?;
                    initial
                }
            };
            let (raw_tx, mut raw_rx) = mpsc::channel(
                cfg.agent
                    .buffer_size
                    .min(net_identity_agent::transport::buffer::MAX_RAW_SLOTS),
            );
            let hn = hostname.clone();
            let aliases = cfg.agent.ad_aliases.clone();
            let store = spool.clone();
            let tx = tx.clone();
            subscriptions.push(collector::evtlog::subscribe(
                channel,
                query,
                raw_tx,
                stats.clone(),
                Some(&bookmark),
            )?);
            tasks.spawn(async move {
                while let Some((xml, ticket, position)) = raw_rx.recv().await {
                    let parsed = if feed == "ad" {
                        ad_events::parse_ad_xml_with_aliases(&xml, &aliases)
                            .map(|ev| syslog::ad_observation(&hn, ev))
                    } else {
                        dhcp_events::parse_dhcp_xml(&xml)
                            .map(|ev| syslog::dhcp_observation(&hn, ev))
                    };
                    match parsed.and_then(syslog::windows_frame) {
                        Ok(message) => {
                            let frame = Frame::observation(message, ticket);
                            store
                                .stage(
                                    feed,
                                    channel,
                                    position.as_bytes(),
                                    std::slice::from_ref(&frame),
                                )
                                .await?;
                            tx.send(frame).await.context("event sender stopped")?;
                        }
                        Err(err) => {
                            warn!(channel,error=%err,"Invalid Windows record");
                            store.stage(feed, channel, position.as_bytes(), &[]).await?;
                        }
                    }
                }
                anyhow::bail!("{channel} subscription stopped unexpectedly")
            });
        }
        Ok(())
    }.await;
    #[cfg(windows)]
    if let Err(error) = startup {
        tracing::error!(%error, "Cannot reopen event source, draining saved deliveries before stopping");
        while spool.awaiting_receipts(watermark).await? {
            tokio::select! {
                stop=tokio::signal::ctrl_c()=> {stop?;break;}
                result=tasks.join_next()=> {
                    let worker=result.context("no agent workers")??;
                    worker?;
                    break;
                }
                _=tokio::time::sleep(Duration::from_millis(250))=>{}
            }
        }
        return Err(error);
    }
    #[cfg(not(windows))]
    warn!("Windows collectors unavailable on this platform");

    // The first heartbeat now follows durable initialization of all cursors.
    if let Some(tx) = ad_tx.as_ref().or(dhcp_tx.as_ref()) {
        let htx = tx.clone();
        let hstats = stats.clone();
        tasks.spawn(async move {
            heartbeat::run_heartbeat(hostname, htx, &hstats, Duration::from_secs(60)).await;
            anyhow::bail!("Heartbeat stopped unexpectedly")
        });
    }
    info!("Agent running — press Ctrl+C to stop");
    tokio::select! {
        stop=tokio::signal::ctrl_c()=>stop?,
        result=tasks.join_next()=>{
            let worker = result.context("no agent workers")??;
            worker?;
            anyhow::bail!("Agent worker stopped unexpectedly");
        }
    }
    #[cfg(windows)]
    drop(subscriptions);
    info!(counters=?stats.snapshot(),"Stopping agent, saved deliveries resume on restart");
    Ok(())
}

/// Dry-run mode: prints sample syslog output without TLS.
///
/// Parameters: `cfg` - agent config, `hostname` - resolved hostname.
/// Returns: `Ok(())` after Ctrl+C.
async fn run_dry(_cfg: config::AgentConfig, hostname: &str) -> Result<()> {
    let sample_ad =
        syslog::format_ad_event(hostname, "jan.kowalski", "10.0.1.50", "52431", 4768, "0x0");
    let sample_dhcp = syslog::format_dhcp_event(
        hostname,
        "10.0.1.50",
        "AA:BB:CC:DD:EE:FF",
        "WORKSTATION01",
        86400,
    );
    info!("Sample AD syslog:   {}", sample_ad);
    info!("Sample DHCP syslog: {}", sample_dhcp);
    info!(
        "Framed AD:   {:?}",
        String::from_utf8_lossy(&syslog::frame_octet_counting(&sample_ad))
    );
    info!(
        "Framed DHCP: {:?}",
        String::from_utf8_lossy(&syslog::frame_octet_counting(&sample_dhcp))
    );

    info!("Dry-run complete. Press Ctrl+C to exit.");
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_hidden_service_subcommand_with_config_path() {
        let cli = Cli::try_parse_from([
            "net-identity-agent",
            "--config",
            "C:\\TrueID\\config.toml",
            "service",
        ])
        .expect("service subcommand should parse");

        assert_eq!(cli.config, PathBuf::from("C:\\TrueID\\config.toml"));
        assert!(matches!(cli.command, Commands::Service));
    }
}
