# ADR 0008: Sensor identity

- Status: accepted (issues #13 and #75, owner-approved identity model; recorded after the fact)
- Scope: what identifies a sensor, how it is created and stored, and what the SIEM keys on

This ADR records a decision that was already made and implemented. Sources:
[#13](https://github.com/FluffyHorizon1/chimera/issues/13) (the model) and
[#75](https://github.com/FluffyHorizon1/chimera/issues/75) (the SIEM's identity binding and the narrowed schema
pattern). The SIEM side is SecureSeaHorseSIEM#28.

## Context

The SIEM keys devices by `device_id`. A Chimera sensor needs a stable identity that survives restarts and that does
not depend on facts about the host that an attacker, an operator or a cloud provider can change or clone.

## Options

1. **Derive it from the host** (hostname, MAC or IP address). Unstable, guessable and easy to collide when an image
   is cloned.
2. **Let the operator set it in the configuration.** Easy to duplicate by copying a file.
3. **Generate a random identifier once and keep it.** Stable, unique and unrelated to anything an attacker sees.

## Decision

- On first run the sensor generates a random **version 4 UUID** (lowercase, hyphenated) as its `sensor_id`, stores it
  in `<state_dir>/sensor-id` with owner-only permissions on every platform (re-applied at each start), and reuses it on
  every later run. The configuration cannot set it; an old `sensor_id` setting fails with a migration hint.
- **Nothing is derived from the hostname or an IP address.** `chimera-sensor sensor-id` prints the identifier
  (creating it if needed) so it can be enrolled.
- The operator-set `[sensor] name` is carried as `sensor.display_name` for display only.
- The SIEM keys on `sensor_id`, never on `display_name`, and checks the `sensor_id` of every record against the one
  enrolled for the sending device (#75). The `device_id` the shipper sends is derived from the `sensor_id`
  (#74); the shipper reads the identity and cannot set one.
- The schema pattern for `sensor_id` is narrowed to the UUID form (#75).
- A corrupt identity file stops the sensor. It is never silently replaced, because a silent new identity would
  detach the sensor from its enrolment and signing key ([ADR 0002](0002-event-signing.md) binds the signing key to
  this `sensor_id`).

## Consequences

- The state directory must be kept and backed up across upgrades. Losing it gives the sensor a new identity, which
  must be enrolled again, together with a new signing key ([SIGNING.md](../SIGNING.md)).
- Copying a state directory to a second host copies the identity and the key, which is why the runbook says never to
  do it.
- Re-identifying a sensor means deleting both `sensor-id` and `signing-key` and enrolling both anew.
