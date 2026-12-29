//! Shared ingestion traits for adapter implementations.

use anyhow::Result;
use trueid_common::model::IdentityEvent;

/// Legacy batch adapter. Existing implementations remain usable.
///
/// For streaming adapters see docs/ADAPTERS.md and the public run_with_ready
/// methods on the AD and DHCP adapters. There is no batch call on the live path.
#[deprecated(
    since = "0.8.0",
    note = "Use the async adapter run_with_ready and EventSender lifecycle described in docs/ADAPTERS.md"
)]
pub trait IngestAdapter {
    /// Fetches identity events from the underlying source.
    ///
    /// Parameters: none.
    /// Returns: list of parsed `IdentityEvent` values or an error.
    fn ingest(&self) -> Result<Vec<IdentityEvent>>;
}
