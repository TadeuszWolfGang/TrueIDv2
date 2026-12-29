//! Notification dispatcher for alert channels.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::sync::Arc;
use trueid_common::db::Db;
use trueid_common::notification::ChannelConfig;

/// Normalized alert payload used by notification integrations.
#[derive(Debug, Clone)]
pub struct AlertPayload {
    pub delivery_id: Option<String>,
    pub rule_name: String,
    pub rule_type: String,
    pub severity: String,
    pub ip: Option<String>,
    pub user: Option<String>,
    pub details: String,
    pub timestamp: DateTime<Utc>,
}

/// Normalized scheduled report payload used by notification integrations.
#[derive(Debug, Clone)]
pub struct ScheduledReportPayload {
    pub title: String,
    pub report_type: String,
    pub period_start: String,
    pub period_end: String,
    pub sections: Value,
}

/// Delivery result for one notification channel.
#[derive(Debug, Clone)]
pub struct DeliveryResult {
    pub outcome: std::result::Result<(), String>,
}

#[derive(Debug, Clone)]
struct NotificationChannel {
    id: i64,
    channel_type: String,
    config: ChannelConfig,
}

/// Notification dispatcher reading channels from DB and delivering alerts.
#[derive(Clone)]
pub struct NotificationDispatcher {
    db: Arc<Db>,
}

impl NotificationDispatcher {
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Builds an outbound webhook client guarded against SSRF.
    ///
    /// Resolves the destination through the shared `webhook_guard` (scheme
    /// allowlist, private/loopback/link-local rejection, DNS pinning) and
    /// disables redirect-following so a validated host cannot bounce the
    /// request to an internal address.
    ///
    /// Parameters: `url` - destination webhook URL.
    /// Returns: hardened per-target HTTP client.
    async fn guarded_webhook_client(&self, url: &str) -> Result<reqwest::Client> {
        let target = crate::webhook_guard::resolve_webhook_target(url)
            .await
            .map_err(|e| anyhow!("webhook destination rejected: {e}"))?;
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if target.requires_dns_pinning {
            builder = builder.resolve_to_addrs(&target.host, &target.addrs);
        }
        builder.build().context("webhook client build failed")
    }

    /// Recheck the rule, link and encrypted configuration before retry.
    /// A disabled or retargeted destination must not receive an old alert.
    pub async fn send_queued(
        &self,
        rule_id: i64,
        channel_id: i64,
        expected: &str,
        alert: &AlertPayload,
    ) -> Result<bool> {
        let row = sqlx::query(
            "SELECT nc.channel_type,nc.config_enc
            FROM notification_channels nc JOIN alert_rule_channels a ON a.channel_id=nc.id
            JOIN alert_rules r ON a.rule_id=r.id
            WHERE r.id=? AND nc.id=? AND nc.enabled=1 AND r.enabled=1",
        )
        .bind(rule_id)
        .bind(channel_id)
        .fetch_optional(self.db.pool())
        .await?;
        let Some(row) = row else { return Ok(false) };
        let raw: String = row.try_get("config_enc")?;
        if trueid_common::db_auth::sha256_hex(&raw) != expected {
            return Ok(false);
        }
        let channel_type: String = row.try_get("channel_type")?;
        let channel = NotificationChannel {
            id: channel_id,
            config: self.db.decode_channel(&channel_type, &raw)?,
            channel_type,
        };
        self.dispatch_channel(&channel, alert).await?;
        Ok(true)
    }

    /// Sends a test notification for a single channel.
    ///
    /// Parameters: `channel_id` - channel id.
    /// Returns: success when test message is delivered.
    pub async fn send_test_channel(&self, channel_id: i64) -> Result<()> {
        let channel = self
            .load_channel_by_id(channel_id)
            .await?
            .ok_or_else(|| anyhow!("Notification channel not found"))?;
        let payload = AlertPayload {
            delivery_id: None,
            rule_name: "TrueID Test".to_string(),
            rule_type: "test".to_string(),
            severity: "info".to_string(),
            ip: None,
            user: None,
            details: "Notification channel configured successfully".to_string(),
            timestamp: Utc::now(),
        };
        self.dispatch_channel(&channel, &payload).await
    }

    /// Sends a scheduled report to provided channel ids.
    ///
    /// Parameters: `channel_ids` - channel ids, `report` - scheduled report payload.
    /// Returns: per-channel delivery outcomes.
    pub async fn dispatch_report(
        &self,
        channel_ids: &[i64],
        report: &ScheduledReportPayload,
    ) -> Vec<DeliveryResult> {
        let mut results = Vec::with_capacity(channel_ids.len());
        for channel_id in channel_ids {
            let channel = match self.load_channel_by_id(*channel_id).await {
                Ok(Some(channel)) => channel,
                Ok(None) => {
                    results.push(DeliveryResult {
                        outcome: Err("channel not found".to_string()),
                    });
                    continue;
                }
                Err(_) => {
                    tracing::warn!(channel_id, "Report channel configuration unavailable");
                    results.push(DeliveryResult {
                        outcome: Err("Channel configuration unavailable".into()),
                    });
                    continue;
                }
            };
            let outcome = self.dispatch_report_channel(&channel, report).await;
            let status = if outcome.is_ok() { "sent" } else { "failed" };
            // Transport and parser errors can contain secret webhook URLs.
            let error_message = outcome.as_ref().err().map(|_| "Report delivery failed");
            let _ = self
                .record_delivery(channel.id, None, status, error_message)
                .await;
            results.push(DeliveryResult {
                outcome: outcome.map_err(|_| "Report delivery failed".to_owned()),
            });
        }
        results
    }

    /// Loads one channel by id (enabled or disabled).
    ///
    /// Parameters: `channel_id` - channel id.
    /// Returns: optional decrypted channel.
    async fn load_channel_by_id(&self, channel_id: i64) -> Result<Option<NotificationChannel>> {
        let row = sqlx::query(
            "SELECT id, channel_type, config_enc
             FROM notification_channels
             WHERE id = ?",
        )
        .bind(channel_id)
        .fetch_optional(self.db.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let cfg_enc: String = row.try_get("config_enc")?;
        let channel_type: String = row.try_get("channel_type")?;
        Ok(Some(NotificationChannel {
            id: row.try_get("id")?,
            config: self.db.decode_channel(&channel_type, &cfg_enc)?,
            channel_type,
        }))
    }

    /// Records one notification delivery in database.
    ///
    /// Parameters: `channel_id` - channel id, `alert_history_id` - optional alert history id, `status` - sent/failed/skipped, `error_message` - optional error.
    /// Returns: insert result.
    async fn record_delivery(
        &self,
        channel_id: i64,
        alert_history_id: Option<i64>,
        status: &str,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO notification_deliveries (channel_id, alert_history_id, status, error_message)
             VALUES (?, ?, ?, ?)",
        )
        .bind(channel_id)
        .bind(alert_history_id)
        .bind(status)
        .bind(error_message)
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Dispatches a payload to one channel by config variant.
    ///
    /// Parameters: `channel` - target channel, `alert` - alert payload.
    /// Returns: delivery result.
    async fn dispatch_channel(
        &self,
        channel: &NotificationChannel,
        alert: &AlertPayload,
    ) -> Result<()> {
        match (&channel.channel_type[..], &channel.config) {
            ("email", ChannelConfig::Email { .. }) => self.send_email(&channel.config, alert).await,
            ("slack", ChannelConfig::Slack { .. }) => self.send_slack(&channel.config, alert).await,
            ("teams", ChannelConfig::Teams { .. }) => self.send_teams(&channel.config, alert).await,
            ("webhook", ChannelConfig::Webhook { .. }) => {
                self.send_generic_webhook(&channel.config, alert).await
            }
            _ => Err(anyhow!("Notification channel type/config mismatch")),
        }
    }

    /// Dispatches a scheduled report to one channel by config variant.
    ///
    /// Parameters: `channel` - target channel, `report` - report payload.
    /// Returns: delivery result.
    async fn dispatch_report_channel(
        &self,
        channel: &NotificationChannel,
        report: &ScheduledReportPayload,
    ) -> Result<()> {
        match (&channel.channel_type[..], &channel.config) {
            ("email", ChannelConfig::Email { .. }) => {
                self.send_report_email(&channel.config, report).await
            }
            ("slack", ChannelConfig::Slack { .. }) => {
                self.send_report_slack(&channel.config, report).await
            }
            ("teams", ChannelConfig::Teams { .. }) => {
                self.send_report_teams(&channel.config, report).await
            }
            ("webhook", ChannelConfig::Webhook { .. }) => {
                self.send_report_webhook(&channel.config, report).await
            }
            _ => Err(anyhow!("Notification channel type/config mismatch")),
        }
    }

    /// Sends alert as HTML email via SMTP.
    ///
    /// Parameters: `config` - typed channel config, `alert` - alert payload.
    /// Returns: SMTP send result.
    async fn send_email(&self, config: &ChannelConfig, alert: &AlertPayload) -> Result<()> {
        let ChannelConfig::Email {
            smtp_host,
            smtp_port,
            smtp_tls,
            smtp_user,
            smtp_pass,
            from_address,
            to_addresses,
            subject_prefix,
        } = config
        else {
            return Err(anyhow!("Invalid email channel config"));
        };

        let mut builder = Message::builder()
            .from(from_address.parse().context("invalid from_address")?)
            .subject(format!(
                "{} {} - {}",
                subject_prefix.as_deref().unwrap_or("[TrueID]"),
                alert.severity.to_uppercase(),
                alert.rule_name
            ))
            .header(ContentType::TEXT_HTML);
        if let Some(id) = &alert.delivery_id {
            builder = builder.message_id(Some(format!("<{id}@trueid.local>")));
        }
        for recipient in to_addresses {
            builder = builder.to(recipient.parse().context("invalid recipient")?);
        }
        let message = builder
            .body(format_email_body(alert))
            .context("failed to build email message")?;

        let mut transport_builder = if *smtp_tls {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(smtp_host)
                .context("failed to create STARTTLS SMTP transport")?
                .port(*smtp_port)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(smtp_host).port(*smtp_port)
        };
        if let (Some(user), Some(pass)) = (smtp_user.as_ref(), smtp_pass.as_ref()) {
            transport_builder =
                transport_builder.credentials(Credentials::new(user.clone(), pass.clone()));
        }
        transport_builder
            .build()
            .send(message)
            .await
            .context("SMTP send failed")?;
        Ok(())
    }

    /// Sends alert to Slack webhook endpoint.
    ///
    /// Parameters: `config` - typed channel config, `alert` - alert payload.
    /// Returns: HTTP send result.
    async fn send_slack(&self, config: &ChannelConfig, alert: &AlertPayload) -> Result<()> {
        let ChannelConfig::Slack {
            webhook_url,
            channel,
            username,
            icon_emoji,
        } = config
        else {
            return Err(anyhow!("Invalid Slack channel config"));
        };
        let color = match alert.severity.as_str() {
            "critical" => "#ef4444",
            "warning" => "#f59e0b",
            _ => "#3b82f6",
        };
        let payload = json!({
            "channel": channel,
            "username": username.as_deref().unwrap_or("TrueID"),
            "icon_emoji": icon_emoji.as_deref().unwrap_or(":shield:"),
            "attachments": [{
                "color": color,
                "title": format!("{} Alert: {}", alert.severity.to_uppercase(), alert.rule_name),
                "fields": [
                    {"title": "Type", "value": alert.rule_type, "short": true},
                    {"title": "Severity", "value": alert.severity, "short": true},
                    {"title": "IP", "value": alert.ip.clone().unwrap_or_else(|| "-".to_string()), "short": true},
                    {"title": "User", "value": alert.user.clone().unwrap_or_else(|| "-".to_string()), "short": true}
                ],
                "footer": "TrueID Identity Correlation Engine",
                "ts": alert.timestamp.timestamp(),
            }]
        });
        let client = self.guarded_webhook_client(webhook_url).await?;
        let mut req = client.post(webhook_url).json(&payload);
        if let Some(id) = &alert.delivery_id {
            req = req.header("Idempotency-Key", id);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Slack webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Sends alert to Teams webhook endpoint as adaptive card.
    ///
    /// Parameters: `config` - typed channel config, `alert` - alert payload.
    /// Returns: HTTP send result.
    async fn send_teams(&self, config: &ChannelConfig, alert: &AlertPayload) -> Result<()> {
        let ChannelConfig::Teams { webhook_url } = config else {
            return Err(anyhow!("Invalid Teams channel config"));
        };
        let color = match alert.severity.as_str() {
            "critical" => "attention",
            "warning" => "warning",
            _ => "accent",
        };
        let payload = json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {"type": "TextBlock", "text": format!("TrueID Alert: {}", alert.rule_name), "weight": "Bolder", "size": "Medium", "color": color},
                        {"type": "FactSet", "facts": [
                            {"title": "Severity", "value": alert.severity},
                            {"title": "Type", "value": alert.rule_type},
                            {"title": "IP", "value": alert.ip.clone().unwrap_or_else(|| "-".to_string())},
                            {"title": "User", "value": alert.user.clone().unwrap_or_else(|| "-".to_string())},
                            {"title": "Time", "value": alert.timestamp.to_rfc3339()},
                        ]}
                    ]
                }
            }]
        });
        let client = self.guarded_webhook_client(webhook_url).await?;
        let mut req = client.post(webhook_url).json(&payload);
        if let Some(id) = &alert.delivery_id {
            req = req.header("Idempotency-Key", id);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Teams webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Sends alert to generic webhook with configurable method and headers.
    ///
    /// Parameters: `config` - typed webhook channel config, `alert` - alert payload.
    /// Returns: HTTP send result.
    async fn send_generic_webhook(
        &self,
        config: &ChannelConfig,
        alert: &AlertPayload,
    ) -> Result<()> {
        let ChannelConfig::Webhook {
            url,
            headers,
            method,
        } = config
        else {
            return Err(anyhow!("Invalid webhook channel config"));
        };
        let method_norm = method.as_deref().unwrap_or("POST").trim().to_uppercase();
        let req_method = if method_norm == "PUT" {
            reqwest::Method::PUT
        } else {
            reqwest::Method::POST
        };
        let payload = json!({
            "type": "alert",
            "delivery_id": alert.delivery_id,
            "rule_name": alert.rule_name,
            "rule_type": alert.rule_type,
            "severity": alert.severity,
            "ip": alert.ip,
            "user": alert.user,
            "details": alert.details,
            "timestamp": alert.timestamp.to_rfc3339(),
        });
        let client = self.guarded_webhook_client(url).await?;
        let mut req = client.request(req_method, url).json(&payload);
        if let Some(map) = headers {
            for (k, v) in map {
                // Host override could redirect routing to an attacker-chosen
                // virtual host on a CDN — never forward it.
                if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("idempotency-key") {
                    continue;
                }
                req = req.header(k, v);
            }
        }
        if let Some(id) = &alert.delivery_id {
            req = req.header("Idempotency-Key", id);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Sends scheduled report as Matrix-themed HTML email.
    ///
    /// Parameters: `config` - typed channel config, `report` - report payload.
    /// Returns: SMTP send result.
    async fn send_report_email(
        &self,
        config: &ChannelConfig,
        report: &ScheduledReportPayload,
    ) -> Result<()> {
        let ChannelConfig::Email {
            smtp_host,
            smtp_port,
            smtp_tls,
            smtp_user,
            smtp_pass,
            from_address,
            to_addresses,
            subject_prefix,
        } = config
        else {
            return Err(anyhow!("Invalid email channel config"));
        };

        let mut builder = Message::builder()
            .from(from_address.parse().context("invalid from_address")?)
            .subject(format!(
                "{} {} report",
                subject_prefix.as_deref().unwrap_or("[TrueID]"),
                report.report_type.to_uppercase()
            ))
            .header(ContentType::TEXT_HTML);
        for recipient in to_addresses {
            builder = builder.to(recipient.parse().context("invalid recipient")?);
        }

        let message = builder
            .body(format_report_email_body(report))
            .context("failed to build report email message")?;

        let mut transport_builder = if *smtp_tls {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(smtp_host)
                .context("failed to create STARTTLS SMTP transport")?
                .port(*smtp_port)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(smtp_host).port(*smtp_port)
        };
        if let (Some(user), Some(pass)) = (smtp_user.as_ref(), smtp_pass.as_ref()) {
            transport_builder =
                transport_builder.credentials(Credentials::new(user.clone(), pass.clone()));
        }
        transport_builder
            .build()
            .send(message)
            .await
            .context("SMTP report send failed")?;
        Ok(())
    }

    /// Sends scheduled report to Slack webhook endpoint.
    ///
    /// Parameters: `config` - typed channel config, `report` - report payload.
    /// Returns: HTTP send result.
    async fn send_report_slack(
        &self,
        config: &ChannelConfig,
        report: &ScheduledReportPayload,
    ) -> Result<()> {
        let ChannelConfig::Slack {
            webhook_url,
            channel,
            username,
            icon_emoji,
        } = config
        else {
            return Err(anyhow!("Invalid Slack channel config"));
        };
        let payload = json!({
            "channel": channel,
            "username": username.as_deref().unwrap_or("TrueID"),
            "icon_emoji": icon_emoji.as_deref().unwrap_or(":shield:"),
            "blocks": [
                {"type":"header","text":{"type":"plain_text","text": report.title}},
                {"type":"section","text":{"type":"mrkdwn","text":
                    format!("*Type:* {}\n*Period:* {} → {}", report.report_type, report.period_start, report.period_end)
                }},
                {"type":"section","text":{"type":"mrkdwn","text":
                    format!("```{}```", serde_json::to_string_pretty(&report.sections).unwrap_or_else(|_| "{}".to_string()))
                }}
            ]
        });
        let client = self.guarded_webhook_client(webhook_url).await?;
        let resp = client.post(webhook_url).json(&payload).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Slack webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Sends scheduled report to Teams webhook endpoint as adaptive card.
    ///
    /// Parameters: `config` - typed channel config, `report` - report payload.
    /// Returns: HTTP send result.
    async fn send_report_teams(
        &self,
        config: &ChannelConfig,
        report: &ScheduledReportPayload,
    ) -> Result<()> {
        let ChannelConfig::Teams { webhook_url } = config else {
            return Err(anyhow!("Invalid Teams channel config"));
        };
        let payload = json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {"type":"TextBlock","text":report.title,"weight":"Bolder","size":"Medium","color":"accent"},
                        {"type":"FactSet","facts":[
                            {"title":"Type","value":report.report_type},
                            {"title":"Period Start","value":report.period_start},
                            {"title":"Period End","value":report.period_end}
                        ]},
                        {"type":"TextBlock","text":serde_json::to_string_pretty(&report.sections).unwrap_or_else(|_| "{}".to_string()),"wrap":true}
                    ]
                }
            }]
        });
        let client = self.guarded_webhook_client(webhook_url).await?;
        let resp = client.post(webhook_url).json(&payload).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Teams webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Sends scheduled report to generic webhook endpoint.
    ///
    /// Parameters: `config` - typed channel config, `report` - report payload.
    /// Returns: HTTP send result.
    async fn send_report_webhook(
        &self,
        config: &ChannelConfig,
        report: &ScheduledReportPayload,
    ) -> Result<()> {
        let ChannelConfig::Webhook {
            url,
            headers,
            method,
        } = config
        else {
            return Err(anyhow!("Invalid webhook channel config"));
        };
        let method_norm = method.as_deref().unwrap_or("POST").trim().to_uppercase();
        let req_method = if method_norm == "PUT" {
            reqwest::Method::PUT
        } else {
            reqwest::Method::POST
        };
        let payload = json!({
            "type": "scheduled_report",
            "title": report.title,
            "report_type": report.report_type,
            "period_start": report.period_start,
            "period_end": report.period_end,
            "sections": report.sections,
        });
        let client = self.guarded_webhook_client(url).await?;
        let mut req = client.request(req_method, url).json(&payload);
        if let Some(map) = headers {
            for (k, v) in map {
                // Host override could redirect routing to an attacker-chosen
                // virtual host on a CDN — never forward it.
                if k.eq_ignore_ascii_case("host") {
                    continue;
                }
                req = req.header(k, v);
            }
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }
}

/// Escapes a value for safe interpolation into HTML email bodies.
///
/// Parameters: `value` - untrusted text (rule names, usernames, IPs).
/// Returns: HTML-escaped string.
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders a compact HTML email body for alert notifications.
///
/// Parameters: `alert` - alert payload.
/// Returns: HTML email body string.
fn format_email_body(alert: &AlertPayload) -> String {
    let mut rows = HashMap::new();
    // Identity fields ultimately derive from network feeds — escape everything.
    rows.insert("Rule", html_escape(&alert.rule_name));
    rows.insert("Type", html_escape(&alert.rule_type));
    rows.insert("Severity", html_escape(&alert.severity));
    rows.insert("IP", html_escape(alert.ip.as_deref().unwrap_or("-")));
    rows.insert("User", html_escape(alert.user.as_deref().unwrap_or("-")));
    rows.insert("Time", html_escape(&alert.timestamp.to_rfc3339()));
    let details = html_escape(&alert.details);
    let mut fields_html = String::new();
    for (k, v) in rows {
        fields_html.push_str(&format!(
            "<tr><td style=\"padding:6px 10px;border:1px solid #d9e0e6;font-weight:600;\">{k}</td>\
             <td style=\"padding:6px 10px;border:1px solid #d9e0e6;\">{v}</td></tr>"
        ));
    }
    format!(
        "<html><body style=\"font-family:Arial,Helvetica,sans-serif;color:#111;\">\
         <h2 style=\"margin:0 0 12px;\">TrueID Alert Notification</h2>\
         <table style=\"border-collapse:collapse;\">{fields_html}</table>\
         <p style=\"margin-top:12px;\"><strong>Details:</strong></p>\
         <pre style=\"background:#f5f7fa;padding:10px;border:1px solid #d9e0e6;\">{details}</pre>\
         </body></html>"
    )
}

/// Renders Matrix-themed HTML email body for scheduled reports.
///
/// Parameters: `report` - scheduled report payload.
/// Returns: HTML body string.
fn format_report_email_body(report: &ScheduledReportPayload) -> String {
    let sections_pretty =
        serde_json::to_string_pretty(&report.sections).unwrap_or_else(|_| "{}".to_string());
    let escaped_sections = html_escape(&sections_pretty);
    format!(
        "<html><body style=\"background:#020a06;color:#c8f7d0;font-family:Consolas,Menlo,monospace;padding:14px;\">\
         <h2 style=\"color:#00ff41;margin:0 0 10px;\">{}</h2>\
         <div style=\"margin-bottom:10px;color:#5a9a6b;\">type={} · period={} → {}</div>\
         <pre style=\"background:#091a11;border:1px solid #0a8a2e;padding:10px;border-radius:4px;color:#c8f7d0;overflow:auto;\">{}</pre>\
         </body></html>",
        html_escape(&report.title),
        html_escape(&report.report_type),
        html_escape(&report.period_start),
        html_escape(&report.period_end),
        escaped_sections
    )
}
