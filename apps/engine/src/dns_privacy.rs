//! Exercise the real warm-up, eligibility SQL and Hickory resolver.
//! Each child gets a fresh process, isolated cache and loopback-only nameserver.
use super::*;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::{
    op::{Message, MessageType},
    rr::{rdata::A, rdata::PTR, Record, RecordType},
};
use std::process::Command;
use tokio::net::UdpSocket;
use trueid_common::model::{IdentityEvent, SourceType};

const HOST: &str = "device.example.";
const IP: &str = "192.0.2.42";

async fn answer(socket: UdpSocket) -> Result<(usize, usize)> {
    let (mut ptr, mut forward) = (0, 0);
    let mut packet = [0; 4096];
    loop {
        let (size, peer) = socket.recv_from(&mut packet).await?;
        let mut reply = Message::from_vec(&packet[..size])?;
        reply.metadata.message_type = MessageType::Response;
        reply.metadata.authoritative = true;
        let [question] = reply.queries.as_slice() else {
            anyhow::bail!("expected a single DNS question")
        };
        let data = match question.query_type {
            RecordType::PTR => {
                assert_eq!(question.name.to_utf8(), "42.2.0.192.in-addr.arpa.");
                ptr += 1;
                RData::PTR(PTR(HOST.parse()?))
            }
            RecordType::A => {
                assert_eq!(question.name.to_utf8(), HOST);
                forward += 1;
                RData::A(A(IP.parse()?))
            }
            other => anyhow::bail!("unexpected query {other:?}"),
        };
        reply.add_answer(Record::from_rdata(question.name.clone(), 60, data));
        socket.send_to(&reply.to_vec()?, peer).await?;
        // A final forward query acts as a barrier after the observation window.
        if forward > 0 {
            return Ok((ptr, forward));
        }
    }
}

async fn probe(case: &str) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let mut ns = NameServerConfig::udp(addr.ip());
    ns.connections[0].port = addr.port();
    let mut builder = Resolver::builder_with_config(
        ResolverConfig::from_name_servers(vec![ns]),
        TokioRuntimeProvider::default(),
    );
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    assert!(DNS_RESOLVER.set(builder.build()?).is_ok());
    let server = tokio::spawn(answer(socket));

    let url = match case {
        "enabled" => "sqlite://ptr.db?mode=rwc",
        "opt-out" => "sqlite://ptr.db?mode=rw",
        _ => "sqlite::memory:",
    };
    let db = Arc::new(trueid_common::db::init_db_with_key(url, None).await?);
    if case == "opt-out" {
        // Reopen the enabled child's database. Expire the cache to make the
        // same mapping eligible again, without clearing the previous answer.
        let result = sqlx::query("UPDATE dns_cache SET expires_at = datetime('now','-1 hour')")
            .execute(db.pool())
            .await?;
        assert_eq!(result.rows_affected(), 1);
    } else {
        db.upsert_mapping(
            IdentityEvent {
                ip: IP.parse()?,
                source: SourceType::Manual,
                user: "fixture".into(),
                timestamp: Utc::now(),
                raw_data: "synthetic".into(),
                mac: None,
                confidence_score: 90,
            },
            None,
        )
        .await?;
        if case != "fresh" {
            db.set_config("dns_resolve_interval_secs", "60").await?;
            db.set_config("dns_cache_ttl_secs", "600").await?;
            sqlx::query(
                "INSERT INTO dns_cache (ip, hostname, resolved_at, expires_at, resolve_count)
                 VALUES (?, 'expired.example', datetime('now','-2 hours'), datetime('now','-1 hour'), 1)",
            )
            .bind(IP)
            .execute(db.pool())
            .await?;
        }
    }
    start_dns_resolver(db.clone(), automatic_ptr_enabled());
    tokio::time::sleep(Duration::from_secs(33)).await;
    let lookup = DNS_RESOLVER.get().unwrap().ipv4_lookup(HOST).await?;
    assert_eq!(lookup.answers()[0].data, RData::A(A(IP.parse()?)));
    let (ptr, forward) = server.await??;
    println!("case={case} PTR={ptr} A={forward}");
    assert_eq!(forward, 1);
    assert_eq!(ptr, usize::from(case == "enabled"));
    let cached: Option<String> = sqlx::query_scalar("SELECT hostname FROM dns_cache WHERE ip=?")
        .bind(IP)
        .fetch_optional(db.pool())
        .await?;
    let expected = match case {
        "enabled" | "opt-out" => Some("device.example"),
        "fresh" => None,
        _ => Some("expired.example"),
    };
    assert_eq!(cached.as_deref(), expected);
    db.pool().close().await;
    Ok(())
}

#[tokio::test]
async fn reverse_dns_requires_consent() -> Result<()> {
    const CASE: &str = "TRUEID_TEST_PTR_CASE";
    if let Ok(case) = std::env::var(CASE) {
        return probe(&case).await;
    }
    let dir = std::env::temp_dir().join(format!("trueid-ptr-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let spawn = |case: &str, value: Option<&std::ffi::OsStr>| {
        let mut child = Command::new(std::env::current_exe()?);
        child
            .current_dir(&dir)
            .args([
                "--exact",
                "dns_resolver::privacy::reverse_dns_requires_consent",
                "--nocapture",
            ])
            .env(CASE, case)
            .env_remove("TRUEID_REVERSE_DNS")
            .stdout(std::process::Stdio::piped());
        if let Some(v) = value {
            child.env("TRUEID_REVERSE_DNS", v);
        }
        child.spawn()
    };
    let mut children = Vec::new();
    for (case, value) in [
        ("fresh", None),
        ("legacy", None),
        ("disabled", Some("false")),
        ("empty", Some("")),
        ("invalid", Some("TRUE")),
        ("enabled", Some("true")),
    ] {
        children.push((case, spawn(case, value.map(AsRef::as_ref))?));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        children.push((
            "unreadable",
            spawn("unreadable", Some(std::ffi::OsStr::from_bytes(b"\xff")))?,
        ));
    }
    let check = |case: &str, child: std::process::Child| -> Result<()> {
        let result = child.wait_with_output()?;
        let output = String::from_utf8(result.stdout)?;
        println!("{output}");
        anyhow::ensure!(
            result.status.success() && output.contains(&format!("case={case} PTR=")),
            "failed DNS case {case}"
        );
        Ok(())
    };
    let mut results: Vec<_> = children
        .into_iter()
        .map(|(case, child)| check(case, child))
        .collect();
    results.push(check("opt-out", spawn("opt-out", Some("false".as_ref()))?));
    std::fs::remove_dir_all(dir)?;
    results.into_iter().collect()
}
