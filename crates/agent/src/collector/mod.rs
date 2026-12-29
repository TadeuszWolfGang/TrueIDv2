//! Event collectors: Windows Event Log subscriptions and DHCP audit files.

use anyhow::{anyhow, Result};
use quick_xml::{escape::resolve_xml_entity, events::BytesRef};

pub mod ad_events;
pub mod dhcp_audit;
pub mod dhcp_events;
#[cfg(windows)]
pub mod evtlog;

pub(super) fn decode_xml_reference(reference: &BytesRef<'_>) -> Result<String> {
    if let Some(ch) = reference.resolve_char_ref()? {
        return Ok(ch.to_string());
    }

    let name: &str = reference.as_ref();
    resolve_xml_entity(name)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("unsupported XML entity reference: &{};", name))
}
