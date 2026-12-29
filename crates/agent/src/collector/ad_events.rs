//! Parser for Active Directory security events (XML from Windows Event Log).

use anyhow::{anyhow, Result};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use super::decode_xml_reference;
use crate::config::AdAlias;

/// Parsed AD security event.
#[derive(Debug, Clone)]
pub struct AdEvent {
    pub event_id: u32,
    pub record_id: Option<u64>,
    pub source_time: Option<chrono::DateTime<chrono::Utc>>,
    pub user: String,
    /// Original TargetUserName when a configured alias changed the session name.
    pub raw_user: Option<String>,
    pub ip: String,
    pub port: String,
    pub status: String,
}

/// Parses a Windows Security event XML into an `AdEvent`.
///
/// Supports Event IDs 4768, 4769, 4770, 4624, 4625.
/// Extracts TargetUserName, IpAddress, IpPort, Status from EventData.
///
/// Parameters: `xml` - raw XML string from EvtRender.
/// Returns: parsed `AdEvent` or an error.
pub fn parse_ad_xml(xml: &str) -> Result<AdEvent> {
    parse_ad_xml_with_aliases(xml, &[])
}

/// Parse Security XML with the agent's explicitly configured account aliases.
pub fn parse_ad_xml_with_aliases(xml: &str, aliases: &[AdAlias]) -> Result<AdEvent> {
    let mut reader = Reader::from_str(xml);

    let mut event_id: Option<u32> = None;
    let mut user: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut ip: Option<String> = None;
    let mut port: Option<String> = None;
    let mut status: Option<String> = None;

    let mut source_time = None;
    let mut record_id = None;
    let mut in_system = false;
    let mut in_event_data = false;
    let mut current_data_name: Option<String> = None;
    let mut capture_event_id = false;
    let mut event_id_text = String::new();
    let mut current_data_value = String::new();

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(ref e) | Event::Start(ref e))
                if in_system && e.name().as_ref() == "TimeCreated" =>
            {
                for attr in e.attributes() {
                    let attr = attr?;
                    if attr.key.as_ref() == "SystemTime" {
                        let ts = attr.normalized_value(XmlVersion::Implicit1_0)?;
                        source_time = Some(chrono::DateTime::parse_from_rfc3339(&ts)?.to_utc());
                    }
                }
            }
            Ok(Event::Start(ref e)) => {
                let name = e.name().as_ref().to_string();
                match name.as_str() {
                    "System" => in_system = true,
                    "EventRecordID" if in_system => {
                        record_id = Some(reader.read_text(e.name())?.trim().parse()?);
                    }
                    "EventID" if in_system => {
                        capture_event_id = true;
                        event_id_text.clear();
                    }
                    "EventData" => in_event_data = true,
                    "Data" if in_event_data => {
                        current_data_name = None;
                        current_data_value.clear();
                        for attr in e.attributes() {
                            let attr = attr?;
                            if attr.key.as_ref() == "Name" {
                                current_data_name = Some(
                                    attr.normalized_value(XmlVersion::Implicit1_0)?.into_owned(),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name().as_ref().to_string();
                match name.as_str() {
                    "System" => in_system = false,
                    "EventID" if capture_event_id => {
                        event_id = Some(
                            event_id_text
                                .trim()
                                .parse()
                                .map_err(|_| anyhow!("invalid EventID"))?,
                        );
                        capture_event_id = false;
                    }
                    "EventData" => in_event_data = false,
                    "Data" => {
                        if let Some(name) = current_data_name.take() {
                            let text = current_data_value.trim().to_string();
                            match name.as_str() {
                                "TargetUserName" => {
                                    anyhow::ensure!(user.is_none(), "duplicate TargetUserName");
                                    user = Some(text);
                                }
                                "TargetDomainName" => {
                                    anyhow::ensure!(domain.is_none(), "duplicate TargetDomainName");
                                    domain = Some(text);
                                }
                                "IpAddress" => {
                                    // Strip leading "::ffff:" for IPv4-mapped addresses.
                                    let clean = text.strip_prefix("::ffff:").unwrap_or(&text);
                                    ip = Some(clean.to_string());
                                }
                                "IpPort" => port = Some(text),
                                "Status" => {
                                    anyhow::ensure!(status.is_none(), "duplicate Status");
                                    status = Some(text);
                                }
                                _ => {}
                            }
                        }
                        current_data_value.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref e)) => {
                if capture_event_id {
                    event_id_text.push_str(&e.xml10_content());
                }
                if current_data_name.is_some() {
                    current_data_value.push_str(&e.xml10_content());
                }
            }
            Ok(Event::CData(ref e)) => {
                if capture_event_id {
                    event_id_text.push_str(&e.xml10_content());
                }
                if current_data_name.is_some() {
                    current_data_value.push_str(&e.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                let value = decode_xml_reference(e)?;
                if capture_event_id {
                    event_id_text.push_str(&value);
                }
                if current_data_name.is_some() {
                    current_data_value.push_str(&value);
                }
            }
            Ok(Event::DocType(_)) => return Err(anyhow!("DOCTYPE is not supported")),
            Ok(Event::Eof) => break,
            Err(err) => return Err(anyhow!("XML parse error: {}", err)),
            _ => {}
        }
        buf.clear();
    }

    let mut user = user.unwrap_or_default();
    let raw_user = canonical_upn(&user, domain.as_deref(), aliases)
        .filter(|upn| upn != &user)
        .map(|upn| std::mem::replace(&mut user, upn));
    Ok(AdEvent {
        record_id,
        source_time,
        event_id: event_id.ok_or_else(|| anyhow!("missing EventID"))?,
        user,
        raw_user,
        ip: ip.unwrap_or_default(),
        port: port.unwrap_or_else(|| "0".to_string()),
        status: status.unwrap_or_default(),
    })
}

fn canonical_upn(user: &str, domain: Option<&str>, aliases: &[AdAlias]) -> Option<String> {
    let (account, realm) = user
        .split_once('@')
        .map_or((user, None), |(u, d)| (u, Some(d)));
    if domain.is_none() && realm.is_none() {
        return None;
    }
    // Every available qualifier must agree. In particular a bare account is
    // never attributed to a domain merely because this DC observed the event.
    let mut matches = aliases.iter().filter(|alias| {
        alias.account.eq_ignore_ascii_case(account)
            && realm.is_none_or(|r| alias.domain.eq_ignore_ascii_case(r))
            && domain.is_none_or(|d| {
                alias.domain.eq_ignore_ascii_case(d)
                    || alias
                        .netbios
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(d))
            })
    });
    let alias = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(format!("{}@{}", alias.account, alias.domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::syslog::ad_observation;
    use trueid_agent_wire::Outcome;

    fn alias() -> AdAlias {
        AdAlias {
            account: "alexdoe".into(),
            domain: "EXAMPLE.TEST".into(),
            netbios: Some("EXAMPLE".into()),
        }
    }

    #[test]
    fn verified_alias_preserves_the_original_account_and_outcome() {
        for (id, status, expected) in [
            (4624, "", Outcome::Success),
            (4625, "0xc000006d", Outcome::Denied),
            (4768, "0x0", Outcome::Success),
            (4768, "0x18", Outcome::Denied),
            (4768, "malformed", Outcome::Unknown),
            (4769, "", Outcome::Unknown),
        ] {
            let xml = format!(
                r#"<Event><System><EventID>{id}</EventID>
                <TimeCreated SystemTime="2025-01-15T12:00:00Z"/></System><EventData>
                <Data Name="TargetUserName">AlexDoe</Data>
                <Data Name="TargetDomainName">example</Data>
                <Data Name="Status">{status}</Data></EventData></Event>"#
            );
            let unconfigured = parse_ad_xml(&xml).unwrap();
            assert_eq!(unconfigured.user, "AlexDoe");
            assert_eq!(unconfigured.raw_user, None);
            let event = parse_ad_xml_with_aliases(&xml, &[alias()]).unwrap();
            assert_eq!(event.user, "alexdoe@EXAMPLE.TEST");
            assert_eq!(event.raw_user.as_deref(), Some("AlexDoe"));
            assert_eq!(ad_observation("ad01", event).outcome(), expected);
        }
    }

    #[test]
    fn match_only_explicit_account_and_consistent_domain_evidence() {
        for (user, domain) in [
            ("alexdoe", Some("example.test")),
            ("alexdoe@Example.Test", None),
            ("ALEXDOE@EXAMPLE.TEST", Some("EXAMPLE")),
        ] {
            assert_eq!(
                canonical_upn(user, domain, &[alias()]).as_deref(),
                Some("alexdoe@EXAMPLE.TEST")
            );
        }
        for (user, domain) in [
            ("alexdoe", None),
            ("alexdoe", Some("OTHER")),
            ("other", Some("EXAMPLE")),
            ("alexdoe@other.test", Some("EXAMPLE")),
            ("alexdoe@example.test", Some("OTHER")),
            ("alexdoe@example.test@other.test", None),
        ] {
            assert_eq!(canonical_upn(user, domain, &[alias()]), None);
        }
        assert_eq!(
            canonical_upn("alexdoe", Some("EXAMPLE"), &[alias(), alias()]),
            None
        );
    }
}
