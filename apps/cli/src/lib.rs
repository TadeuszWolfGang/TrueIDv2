//! Shared readiness contract for the user CLI and the local container probe.

use anyhow::{bail, ensure, Context, Result};
use reqwest::{Certificate, Client, StatusCode, Url};
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
struct Report {
    status: String,
}

fn interpret(code: StatusCode, report: Report) -> Result<bool> {
    match (code, report.status.as_str()) {
        (StatusCode::OK, "ready") => Ok(true),
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready") => Ok(false),
        _ => bail!("invalid readiness response (HTTP {code})"),
    }
}

/// Read the public web status without sending API keys.
pub async fn web_ready(base_url: &str) -> Result<bool> {
    let url = Url::parse(&format!("{}/ready", base_url.trim_end_matches('/')))?;
    let mut client = probe_client();
    if let Some(path) = std::env::var_os("TRUEID_CA_CERT") {
        ensure!(url.scheme() == "https", "TRUEID_CA_CERT requires HTTPS");
        client = client.tls_certs_only(read_roots(path)?);
    }
    probe(client, url, None).await
}

fn read_roots(path: std::ffi::OsString) -> Result<Vec<Certificate>> {
    let pem = std::fs::read(path).context("cannot read TRUEID_CA_CERT")?;
    let roots = Certificate::from_pem_bundle(&pem)?;
    ensure!(!roots.is_empty(), "empty TRUEID_CA_CERT");
    Ok(roots)
}

fn local_web_url(host: &str) -> Result<Url> {
    // The certificate may contain a public DNS name. Never let a probe
    // connect to the public site, another port, or a redirect instead.
    ensure!(
        !host.is_empty()
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')),
        "expected the certificate DNS name or 127.0.0.1"
    );
    let url = Url::parse(&format!("https://{host}:3000/ready"))?;
    ensure!(
        url.host_str() == Some(host.to_ascii_lowercase().as_str()),
        "invalid host"
    );
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ensure!(ip.is_loopback(), "web probe requires a loopback address");
    }
    Ok(url)
}

/// Validate the certificate for the configured name, connecting only to the local web process.
pub async fn local_web_https(host: &str) -> Result<bool> {
    let url = local_web_url(host)?;
    let path = std::env::var_os("TRUEID_CA_CERT").context("missing TRUEID_CA_CERT")?;
    let client = probe_client()
        .resolve(
            url.host_str().context("missing web host")?,
            ([127, 0, 0, 1], 3000).into(),
        )
        .tls_certs_only(read_roots(path)?);
    probe(client, url, None).await
}

/// The service token may only be sent to a loopback engine, never to a
/// user-supplied remote host, proxy or redirect target.
pub async fn engine_ready(addr: std::net::SocketAddr) -> Result<bool> {
    if !addr.ip().is_loopback() {
        bail!("engine probe requires a loopback address");
    }
    let token = std::env::var("ENGINE_SERVICE_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    probe(
        probe_client(),
        Url::parse(&format!("http://{addr}/engine/ready"))?,
        token,
    )
    .await
}

fn probe_client() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
}

async fn probe(client: reqwest::ClientBuilder, url: Url, token: Option<String>) -> Result<bool> {
    let mut request = client.build()?.get(url);
    if let Some(token) = token {
        request = request.header("X-Service-Token", token);
    }
    let response = request.send().await?;
    interpret(response.status(), response.json().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_probe_only_accepts_a_name_or_loopback_ip() {
        for host in ["localhost", "127.0.0.1", "Web.example.test"] {
            let url = local_web_url(host).unwrap();
            assert_eq!(url.port(), Some(3000));
            assert_eq!(url.scheme(), "https");
            assert_eq!(url.path(), "/ready");
        }
        for bad in [
            "",
            "http://localhost",
            "192.0.2.1",
            "0xc0000201",
            "x:8443",
            "x/y",
            "x@host",
            "x?y",
        ] {
            assert!(local_web_url(bad).is_err());
        }
    }

    #[test]
    fn only_a_matching_status_is_valid() {
        let report = |s: &str| Report { status: s.into() };
        assert!(interpret(StatusCode::OK, report("ready")).unwrap());
        assert!(!interpret(StatusCode::SERVICE_UNAVAILABLE, report("not_ready")).unwrap());
        for status in ["unhealthy", "healthy", "not_ready", "unready", ""] {
            assert!(interpret(StatusCode::OK, report(status)).is_err());
        }
        for code in [
            StatusCode::ACCEPTED,
            StatusCode::UNAUTHORIZED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(interpret(code, report("ready")).is_err());
        }
    }

    #[tokio::test]
    async fn engine_probe_is_loopback_only() {
        let err = engine_ready("192.0.2.1:8080".parse().unwrap())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }
}
