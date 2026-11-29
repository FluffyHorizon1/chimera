//! `chimera-ship`: forwards `chimera.event/1` records from the sensor's local spool to the SecureSeaHorse SIEM.
//!
//! Records go to the SIEM as agent-protocol v2 message type `0x0D` (`MSG_DECEPTION`, reserved in
//! FluffyHorizon1/SecureSeaHorseSIEM#28) over the SIEM's existing mutual-TLS agent port, on HMAC-verified sessions
//! only. Delivery is at-least-once with a durable cursor; see `docs/SHIPPING.md` for the protocol details, the
//! delivery rules and the open gaps.
//!
//! Modules:
//!
//! - [`frame`]: v2 frame header, HMAC and heartbeat encoding, matched to the SIEM's C++ code.
//! - [`identity`]: the sensor's `sensor_id` and the SIEM `device_id` derived from it.
//! - [`batch`]: the `MSG_DECEPTION` payload (`CHIMERA-DECEPTION/1`), agreed with the SIEM side (#10, #75).
//! - [`spool`]: reads complete records from the sensor's spool files, within the SIEM's limits.
//! - [`state`]: the durable cursor.
//! - [`transport`]: the [`transport::Connector`] / [`transport::Session`] seam and the SIEM implementation.
//! - [`shipper`]: the loop that ties them together.
//!
//! Shipping is disabled by default; with it disabled, nothing in this crate opens a connection.

pub mod backoff;
pub mod batch;
pub mod config;
pub mod frame;
pub mod identity;
pub mod shipper;
pub mod spool;
pub mod state;
pub mod tls;
pub mod transport;

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::watch;

/// Run the shipper for a loaded configuration. Returns immediately, without any network activity (and without
/// reading the sensor identity), when shipping is disabled. Otherwise it reads the sensor's identity first and
/// refuses to start if it is missing, unsafe or corrupt, or if the deprecated `ship.device_id` does not match it.
pub async fn run(
    config: &config::Config,
    stats: Arc<shipper::ShipStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    config.validate()?;
    if !config.ship.enabled {
        tracing::info!("shipping is disabled (ship.enabled = false); not connecting anywhere");
        return Ok(());
    }
    let identity = identity::resolve(&config.ship)?;
    tracing::info!(sensor_id = %identity.sensor_id, device_id = identity.device_id, "shipping as this sensor");
    state::secure_existing(&config.ship.state_dir, config.ship.share_with_group).with_context(
        || {
            format!(
                "restricting access to ship.state_dir {}",
                config.ship.state_dir.display()
            )
        },
    )?;
    let connector = transport::SiemConnector::new(config, &identity)?;
    shipper::run(
        shipper::Settings::new(&config.ship, &identity),
        connector,
        stats,
        shutdown,
    )
    .await
}
