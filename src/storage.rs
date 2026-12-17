//! Persistence through the SDK `ConfigStore` using a versioned, escaped text format.

use sunrise_plugin_sdk::config::ConfigStore;
use sunrise_plugin_sdk::error::{SdkError, SdkResult};
use sunrise_plugin_sdk::identity::PlayerId;

use crate::model::{ModerationState, Punishment, PunishmentKind, Target};

pub const STATE_PATH: &str = "state.dat";
const HEADER: &str = "sunrise-moderation-state-v1";
const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn config_error(message: impl Into<String>) -> SdkError {
    SdkError::ConfigError(message.into())
}

fn encode_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_field(input: &str) -> SdkResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(config_error(format!(
                    "truncated escape sequence in moderation state field '{input}'"
                )));
            }
            let high = hex_value(bytes[index + 1]).ok_or_else(|| {
                config_error(format!(
                    "invalid hex escape in moderation state field '{input}'"
                ))
            })?;
            let low = hex_value(bytes[index + 2]).ok_or_else(|| {
                config_error(format!(
                    "invalid hex escape in moderation state field '{input}'"
                ))
            })?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| config_error("moderation state field is not valid UTF-8 after decoding"))
}

fn parse_u64(field: &str, label: &str) -> SdkResult<u64> {
    field
        .parse::<u64>()
        .map_err(|_| config_error(format!("invalid {label} '{field}' in moderation state")))
}

fn parse_optional_u64(field: &str, label: &str) -> SdkResult<Option<u64>> {
    if field == "-" {
        return Ok(None);
    }
    parse_u64(field, label).map(Some)
}

fn decode_optional_string(field: &str) -> SdkResult<Option<String>> {
    if field == "-" {
        return Ok(None);
    }
    decode_field(field).map(Some)
}

/// Serialize the complete moderation state to the persisted text format.
#[must_use]
pub fn serialize_state(state: &ModerationState) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    out.push_str(&format!("next_id\t{}\n", state.next_id));
    for punishment in &state.punishments {
        let uuid = punishment
            .target
            .uuid
            .map_or_else(|| "-".to_owned(), |id| id.to_string());
        let expires = punishment
            .expires_at_ms
            .map_or_else(|| "-".to_owned(), |value| value.to_string());
        let revoked_by = punishment
            .revoked_by
            .as_deref()
            .map_or_else(|| "-".to_owned(), encode_field);
        let revoked_reason = punishment
            .revoked_reason
            .as_deref()
            .map_or_else(|| "-".to_owned(), encode_field);
        out.push_str(&format!(
            "punishment\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            punishment.id,
            punishment.kind.as_str(),
            uuid,
            encode_field(&punishment.target.name),
            encode_field(&punishment.actor),
            encode_field(&punishment.reason),
            punishment.created_at_ms,
            expires,
            u8::from(punishment.revoked),
            revoked_by,
            revoked_reason
        ));
    }
    out
}

/// Parse the persisted text format back into moderation state.
pub fn parse_state(raw: &str) -> SdkResult<ModerationState> {
    let mut lines = raw.lines();
    let header = lines
        .next()
        .ok_or_else(|| config_error("moderation state is empty"))?;
    if header.trim() != HEADER {
        return Err(config_error(format!(
            "unsupported moderation state header '{}'",
            header.trim()
        )));
    }
    let mut state = ModerationState::default();
    for (line_index, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.first().copied() {
            Some("next_id") => {
                if fields.len() != 2 {
                    return Err(config_error(format!(
                        "line {}: expected next_id with one value",
                        line_index + 2
                    )));
                }
                state.next_id = parse_u64(fields[1], "next_id")?;
            }
            Some("punishment") => {
                if fields.len() != 12 {
                    return Err(config_error(format!(
                        "line {}: expected 12 punishment fields, found {}",
                        line_index + 2,
                        fields.len()
                    )));
                }
                let id = parse_u64(fields[1], "punishment id")?;
                let kind = PunishmentKind::parse(fields[2]).ok_or_else(|| {
                    config_error(format!(
                        "line {}: unknown punishment kind '{}'",
                        line_index + 2,
                        fields[2]
                    ))
                })?;
                let uuid = if fields[3] == "-" {
                    None
                } else {
                    Some(PlayerId::parse_str(fields[3]).map_err(|_| {
                        config_error(format!(
                            "line {}: invalid target uuid '{}'",
                            line_index + 2,
                            fields[3]
                        ))
                    })?)
                };
                let name = decode_field(fields[4])?;
                let actor = decode_field(fields[5])?;
                let reason = decode_field(fields[6])?;
                let created_at_ms = parse_u64(fields[7], "created_at_ms")?;
                let expires_at_ms = parse_optional_u64(fields[8], "expires_at_ms")?;
                let revoked = match fields[9] {
                    "0" => false,
                    "1" => true,
                    other => {
                        return Err(config_error(format!(
                            "line {}: invalid revoked flag '{other}'",
                            line_index + 2
                        )));
                    }
                };
                let revoked_by = decode_optional_string(fields[10])?;
                let revoked_reason = decode_optional_string(fields[11])?;
                state.punishments.push(Punishment {
                    id,
                    kind,
                    target: Target { uuid, name },
                    actor,
                    reason,
                    created_at_ms,
                    expires_at_ms,
                    revoked,
                    revoked_by,
                    revoked_reason,
                });
                if id >= state.next_id {
                    state.next_id = id.saturating_add(1);
                }
            }
            Some(other) => {
                return Err(config_error(format!(
                    "line {}: unknown record type '{other}'",
                    line_index + 2
                )));
            }
            None => {}
        }
    }
    if state.next_id == 0 {
        state.next_id = 1;
    }
    Ok(state)
}

pub fn load_state(config: &dyn ConfigStore) -> SdkResult<ModerationState> {
    let Some(raw) = config.load_raw(STATE_PATH)? else {
        return Ok(ModerationState {
            next_id: 1,
            punishments: Vec::new(),
        });
    };
    parse_state(&raw)
}

pub fn save_state(config: &dyn ConfigStore, state: &ModerationState) -> SdkResult<()> {
    let raw = serialize_state(state);
    config.save_raw(STATE_PATH, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sunrise_plugin_sdk::config::MemoryConfigStore;

    fn sample_state() -> ModerationState {
        let mut state = ModerationState::default();
        let player_id = PlayerId::from_bytes([9; 16]);
        state.record(
            PunishmentKind::Ban,
            Target::new("Griefer\tName").with_uuid(player_id),
            "Admin",
            "griefing 100% spawn\twith\nnewline",
            1_000,
            Some(2_000),
        );
        let warn = state.record(
            PunishmentKind::Warn,
            Target::new("Warned"),
            "Mod",
            "spam",
            1_500,
            None,
        );
        state.punishments[0].revoked = true;
        state.punishments[0].revoked_by = Some("Appeals".to_owned());
        state.punishments[0].revoked_reason = Some("accepted".to_owned());
        assert_eq!(warn.id, 2);
        state
    }

    #[test]
    fn missing_state_loads_empty() {
        let config = MemoryConfigStore::new();
        let state = match load_state(&config) {
            Ok(state) => state,
            Err(err) => panic!("unexpected load error: {err}"),
        };
        assert!(state.punishments.is_empty());
        assert_eq!(state.next_id, 1);
    }

    #[test]
    fn roundtrip_through_config_store_preserves_every_field() {
        let config = MemoryConfigStore::new();
        let state = sample_state();
        assert!(save_state(&config, &state).is_ok());
        let loaded = match load_state(&config) {
            Ok(loaded) => loaded,
            Err(err) => panic!("load failed: {err}"),
        };
        assert_eq!(loaded, state);
    }

    #[test]
    fn parse_rejects_bad_headers_and_records() {
        assert!(parse_state("").is_err());
        assert!(parse_state("wrong-header\n").is_err());
        assert!(parse_state("sunrise-moderation-state-v1\nbogus\t1\n").is_err());
        assert!(parse_state("sunrise-moderation-state-v1\npunishment\t1\n").is_err());
        assert!(parse_state("sunrise-moderation-state-v1\nnext_id\tmany\n").is_err());
    }
}
