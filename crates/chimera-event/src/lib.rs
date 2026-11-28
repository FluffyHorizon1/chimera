//! Chimera event schema.
//!
//! Every record a Chimera decoy emits carries [`SCHEMA`] so that downstream consumers (the SIEM adapter and the
//! training-data pipeline) can reject records they do not understand.

/// Identifier and major version of the event schema. Bumped on any breaking change.
pub const SCHEMA: &str = "chimera.event/1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_identifier_is_versioned() {
        assert!(SCHEMA.starts_with("chimera.event/"));
    }
}
