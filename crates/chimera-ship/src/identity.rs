//! The device identity the shipper reports to the SIEM (#74).
//!
//! The SIEM identifies an agent by an integer `device_id` (in the batch header and the heartbeat). The shipper does
//! not take it from its own configuration: it reads the sensor's persisted `sensor_id` from the sensor's state
//! directory (`[ship] sensor_state_dir`, the sensor's `[sensor] state_dir`) and derives `device_id` from it with
//! [`chimera_event::identity::siem_device_id`]. The same value is in the sensor's enrolment record
//! (`chimera-sensor signing-key show`), so the SIEM enrols one identity, not two hand-matched ones.
//!
//! The shipper only reads the identity file, with the sensor's own rules ([`chimera_event::identity::load`]): it
//! never creates an identity, and it refuses to start if the file is missing, unsafe or corrupt. Records whose
//! `sensor.sensor_id` is not this identity are not shipped (see [`crate::spool`]).
//!
//! `[ship] device_id` is deprecated: it is accepted only if it equals the derived value, so that an old
//! configuration either keeps working unchanged or fails with a message giving the value to enrol.

use anyhow::{Result, bail};
use uuid::Uuid;

use crate::config::ShipConfig;

/// The resolved identity of the sensor this shipper forwards for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceIdentity {
    /// The sensor's `sensor_id` (from `<sensor_state_dir>/sensor-id`).
    pub sensor_id: Uuid,
    /// The SIEM `device_id` derived from `sensor_id`.
    pub device_id: i32,
}

impl DeviceIdentity {
    /// The identity for `sensor_id`.
    pub fn new(sensor_id: Uuid) -> Self {
        Self {
            sensor_id,
            device_id: chimera_event::identity::siem_device_id(&sensor_id),
        }
    }
}

/// Read the sensor's identity (read-only) and check the deprecated `[ship] device_id` against it.
pub fn resolve(ship: &ShipConfig) -> Result<DeviceIdentity> {
    let dir = &ship.sensor_state_dir;
    let path = chimera_event::identity::sensor_id_path(dir);
    let sensor_id = match chimera_event::identity::load(dir) {
        Ok(Some(id)) => id,
        Ok(None) => bail!(
            "the sensor identity {} does not exist. The shipper never creates it: run `chimera-sensor sensor-id` \
             (or start the sensor) with the sensor configuration first, and check that ship.sensor_state_dir is \
             the sensor's [sensor] state_dir",
            path.display()
        ),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "cannot use the sensor identity {}; the shipper will not start without a valid one",
                path.display()
            )));
        }
    };
    let identity = DeviceIdentity::new(sensor_id);
    if let Some(configured) = ship.device_id
        && configured != identity.device_id
    {
        bail!(
            "ship.device_id = {configured} is deprecated and does not match this sensor: the SIEM device_id is \
             now derived from sensor_id {sensor_id} and is {derived}. Remove ship.device_id from the shipper \
             configuration and enrol (or re-enrol) the sensor in the SIEM as device_id {derived} (see \
             docs/SHIPPING.md, \"Device identity\")",
            derived = identity.device_id
        );
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const ID: &str = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";

    fn ship(dir: &Path, device_id: Option<i32>) -> ShipConfig {
        ShipConfig {
            sensor_state_dir: dir.to_path_buf(),
            device_id,
            ..ShipConfig::default()
        }
    }

    fn write_id(dir: &Path, content: &str) {
        std::fs::write(chimera_event::identity::sensor_id_path(dir), content).unwrap();
    }

    #[test]
    fn derives_device_id_from_sensor_id() {
        let d = tempfile::tempdir().unwrap();
        write_id(d.path(), &format!("{ID}\n"));
        let id = resolve(&ship(d.path(), None)).unwrap();
        assert_eq!(id.sensor_id.to_string(), ID);
        assert_eq!(
            id.device_id,
            chimera_event::identity::siem_device_id(&id.sensor_id)
        );
        assert!(id.device_id >= 1 << 30);
        // The deprecated key is accepted when it equals the derived value.
        assert_eq!(resolve(&ship(d.path(), Some(id.device_id))).unwrap(), id);
    }

    #[test]
    fn mismatched_deprecated_device_id_is_a_migration_error() {
        let d = tempfile::tempdir().unwrap();
        write_id(d.path(), &format!("{ID}\n"));
        let derived = resolve(&ship(d.path(), None)).unwrap().device_id;
        let err = format!("{:#}", resolve(&ship(d.path(), Some(7001))).unwrap_err());
        assert!(err.contains("deprecated"), "{err}");
        assert!(err.contains(&derived.to_string()), "{err}");
        assert!(err.contains("Remove ship.device_id"), "{err}");
    }

    #[test]
    fn missing_identity_is_never_created() {
        let d = tempfile::tempdir().unwrap();
        let err = format!("{:#}", resolve(&ship(d.path(), None)).unwrap_err());
        assert!(err.contains("does not exist"), "{err}");
        assert!(err.contains("chimera-sensor sensor-id"), "{err}");
        assert!(!chimera_event::identity::sensor_id_path(d.path()).exists());
        // Nor its directory.
        let gone = d.path().join("absent");
        assert!(resolve(&ship(&gone, None)).is_err());
        assert!(!gone.exists());
    }

    #[test]
    fn corrupt_identity_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        for bad in [
            "",
            "not-a-uuid\n",
            &ID.to_uppercase(),
            "00000000-0000-0000-0000-000000000000\n",
        ] {
            write_id(d.path(), bad);
            let err = format!("{:#}", resolve(&ship(d.path(), None)).unwrap_err());
            assert!(err.contains("corrupt"), "{bad:?}: {err}");
        }
        // Unchanged: the shipper never rewrites it.
        assert_eq!(
            std::fs::read_to_string(chimera_event::identity::sensor_id_path(d.path())).unwrap(),
            "00000000-0000-0000-0000-000000000000\n"
        );
    }
}
