//! Moderation domain model, duration parsing, and audit state.

use sunrise_plugin_sdk::identity::PlayerId;

/// The kind of moderation action recorded in the audit trail.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PunishmentKind {
    Ban,
    IpBan,
    Mute,
    Warn,
    Kick,
}

impl PunishmentKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::IpBan => "ipban",
            Self::Mute => "mute",
            Self::Warn => "warn",
            Self::Kick => "kick",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ban" => Some(Self::Ban),
            "ipban" | "banip" | "ip-ban" => Some(Self::IpBan),
            "mute" => Some(Self::Mute),
            "warn" => Some(Self::Warn),
            "kick" => Some(Self::Kick),
            _ => None,
        }
    }

    /// Only bans and mutes are active restrictions; warns and kicks are history entries.
    #[must_use]
    pub const fn is_restriction(self) -> bool {
        matches!(self, Self::Ban | Self::IpBan | Self::Mute)
    }
}

/// A moderation target, optionally resolved to a UUID with a canonical name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub uuid: Option<PlayerId>,
    pub name: String,
}

impl Target {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            uuid: None,
            name: name.into(),
        }
    }

    #[must_use]
    pub fn with_uuid(mut self, uuid: PlayerId) -> Self {
        self.uuid = Some(uuid);
        self
    }

    /// Two targets refer to the same player when either UUID matches or names match case-insensitively.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        match (self.uuid, other.uuid) {
            (Some(left), Some(right)) if left == right => true,
            _ => self.name.eq_ignore_ascii_case(&other.name),
        }
    }

    #[must_use]
    pub fn matches_player(&self, id: PlayerId, name: &str) -> bool {
        self.uuid == Some(id) || self.name.eq_ignore_ascii_case(name)
    }

    #[must_use]
    pub fn matches_query(&self, query: &str) -> bool {
        let query = query.trim();
        if self.name.eq_ignore_ascii_case(query) {
            return true;
        }
        if let Ok(id) = PlayerId::parse_str(query) {
            return self.uuid == Some(id);
        }
        false
    }
}

/// One moderation action in the audit trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Punishment {
    pub id: u64,
    pub kind: PunishmentKind,
    pub target: Target,
    pub actor: String,
    pub reason: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub revoked: bool,
    pub revoked_by: Option<String>,
    pub revoked_reason: Option<String>,
}

impl Punishment {
    #[must_use]
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        !self.revoked && self.expires_at_ms.is_none_or(|expires| now_ms < expires)
    }

    #[must_use]
    pub fn is_active_restriction_at(&self, now_ms: u64) -> bool {
        self.kind.is_restriction() && self.is_active_at(now_ms)
    }
}

/// All moderation state, persisted as a whole through the SDK `ConfigStore`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModerationState {
    pub next_id: u64,
    pub punishments: Vec<Punishment>,
}

impl ModerationState {
    pub fn record(
        &mut self,
        kind: PunishmentKind,
        target: Target,
        actor: impl Into<String>,
        reason: impl Into<String>,
        created_at_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Punishment {
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let punishment = Punishment {
            id,
            kind,
            target,
            actor: actor.into(),
            reason: reason.into(),
            created_at_ms,
            expires_at_ms,
            revoked: false,
            revoked_by: None,
            revoked_reason: None,
        };
        self.punishments.push(punishment.clone());
        punishment
    }

    #[must_use]
    pub fn active_for_target(
        &self,
        kind: PunishmentKind,
        target: &Target,
        now_ms: u64,
    ) -> Option<&Punishment> {
        self.punishments.iter().rev().find(|punishment| {
            punishment.kind == kind
                && punishment.is_active_at(now_ms)
                && punishment.target.matches(target)
        })
    }

    #[must_use]
    pub fn active_for_query(
        &self,
        kind: PunishmentKind,
        query: &str,
        now_ms: u64,
    ) -> Option<&Punishment> {
        self.punishments.iter().rev().find(|punishment| {
            punishment.kind == kind
                && punishment.is_active_at(now_ms)
                && punishment.target.matches_query(query)
        })
    }

    #[must_use]
    pub fn active_for_player(
        &self,
        kind: PunishmentKind,
        player: PlayerId,
        name: &str,
        now_ms: u64,
    ) -> Option<&Punishment> {
        self.punishments.iter().rev().find(|punishment| {
            punishment.kind == kind
                && punishment.is_active_at(now_ms)
                && punishment.target.matches_player(player, name)
        })
    }

    pub fn revoke_active(
        &mut self,
        kind: PunishmentKind,
        query: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> usize {
        let mut count = 0;
        for punishment in &mut self.punishments {
            if punishment.kind == kind
                && punishment.is_active_at(now_ms)
                && punishment.target.matches_query(query)
            {
                punishment.revoked = true;
                punishment.revoked_by = Some(actor.to_owned());
                punishment.revoked_reason = Some(reason.to_owned());
                count += 1;
            }
        }
        count
    }

    #[must_use]
    pub fn history_for_query(&self, query: &str) -> Vec<Punishment> {
        let mut entries = self
            .punishments
            .iter()
            .filter(|punishment| punishment.target.matches_query(query))
            .cloned()
            .collect::<Vec<_>>();
        entries.sort_by_key(|punishment| punishment.id);
        entries
    }
}

/// Parse a duration such as `10m`, `2h`, `7d`, `1w`, `1h30m`, or `perm` into milliseconds.
///
/// Returns `Ok(None)` for a permanent duration.
pub fn parse_duration(raw: &str) -> Result<Option<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if trimmed.eq_ignore_ascii_case("perm")
        || trimmed.eq_ignore_ascii_case("permanent")
        || trimmed.eq_ignore_ascii_case("forever")
    {
        return Ok(None);
    }

    let bytes = trimmed.as_bytes();
    let mut index = 0;
    let mut total_ms: u64 = 0;
    let mut segments = 0usize;
    while index < bytes.len() {
        let number_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if number_start == index {
            return Err(format!("invalid duration '{raw}'"));
        }
        let number = trimmed[number_start..index]
            .parse::<u64>()
            .map_err(|_| format!("invalid duration '{raw}'"))?;
        let unit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        if unit_start == index {
            return Err(format!(
                "duration segment is missing a unit (s, m, h, d, w) in '{raw}'"
            ));
        }
        let unit = trimmed[unit_start..index].to_ascii_lowercase();
        let multiplier = match unit.as_str() {
            "s" | "sec" | "secs" | "second" | "seconds" => 1_000,
            "m" | "min" | "mins" | "minute" | "minutes" => 60_000,
            "h" | "hour" | "hours" => 3_600_000,
            "d" | "day" | "days" => 86_400_000,
            "w" | "week" | "weeks" => 604_800_000,
            _ => return Err(format!("unknown duration unit '{unit}' in '{raw}'")),
        };
        if number == 0 {
            return Err("duration must be greater than zero".to_owned());
        }
        let segment = number
            .checked_mul(multiplier)
            .ok_or_else(|| "duration is too large".to_owned())?;
        total_ms = total_ms
            .checked_add(segment)
            .ok_or_else(|| "duration is too large".to_owned())?;
        segments += 1;
    }
    if segments == 0 || total_ms == 0 {
        return Err(format!("invalid duration '{raw}'"));
    }
    Ok(Some(total_ms))
}

/// Render a millisecond duration in a compact human-readable form.
#[must_use]
pub fn format_duration(ms: u64) -> String {
    if ms == 0 {
        return "0s".to_owned();
    }
    let units = [
        ("w", 604_800_000u64),
        ("d", 86_400_000),
        ("h", 3_600_000),
        ("m", 60_000),
        ("s", 1_000),
    ];
    let mut remaining = ms;
    let mut parts = Vec::new();
    for (label, unit_ms) in units {
        let count = remaining / unit_ms;
        if count > 0 {
            parts.push(format!("{count}{label}"));
            remaining %= unit_ms;
        }
    }
    if remaining > 0 {
        parts.push(format!("{remaining}ms"));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parser_handles_units_and_perm() {
        assert_eq!(parse_duration("1s"), Ok(Some(1_000)));
        assert_eq!(parse_duration("10m"), Ok(Some(600_000)));
        assert_eq!(parse_duration("2h"), Ok(Some(7_200_000)));
        assert_eq!(parse_duration("7d"), Ok(Some(604_800_000)));
        assert_eq!(parse_duration("1w"), Ok(Some(604_800_000)));
        assert_eq!(parse_duration("1h30m"), Ok(Some(5_400_000)));
        assert_eq!(parse_duration("perm"), Ok(None));
        assert_eq!(parse_duration("PERMANENT"), Ok(None));
    }

    #[test]
    fn duration_parser_rejects_bad_input() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("10x").is_err());
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("-5m").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("99999999999999999999w").is_err());
    }

    #[test]
    fn format_duration_roundtrips_common_values() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(600_000), "10m");
        assert_eq!(format_duration(5_400_000), "1h 30m");
        assert_eq!(format_duration(1_500), "1s 500ms");
    }

    #[test]
    fn active_check_respects_expiry_and_revocation() {
        let mut state = ModerationState::default();
        let target = Target::new("Griefer");
        let ban = state.record(
            PunishmentKind::Ban,
            target.clone(),
            "Admin",
            "griefing",
            1_000,
            Some(2_000),
        );
        assert_eq!(ban.id, 1);
        assert!(
            state
                .active_for_query(PunishmentKind::Ban, "griefer", 1_500)
                .is_some()
        );
        assert!(
            state
                .active_for_query(PunishmentKind::Ban, "griefer", 2_000)
                .is_none()
        );
        assert!(
            state
                .active_for_query(PunishmentKind::Ban, "griefer", 1_000)
                .is_some()
        );
    }

    #[test]
    fn revoke_marks_only_active_matching_entries() {
        let mut state = ModerationState::default();
        state.record(
            PunishmentKind::Ban,
            Target::new("Griefer"),
            "Admin",
            "first",
            100,
            None,
        );
        state.record(
            PunishmentKind::Ban,
            Target::new("Other"),
            "Admin",
            "other",
            100,
            None,
        );
        assert_eq!(
            state.revoke_active(PunishmentKind::Ban, "GRIEFER", "Mod", "appeal", 200),
            1
        );
        assert!(
            state
                .active_for_query(PunishmentKind::Ban, "Griefer", 300)
                .is_none()
        );
        assert!(
            state
                .active_for_query(PunishmentKind::Ban, "Other", 300)
                .is_some()
        );
        let history = state.history_for_query("Griefer");
        assert_eq!(history.len(), 1);
        assert!(history[0].revoked);
        assert_eq!(history[0].revoked_by.as_deref(), Some("Mod"));
        assert_eq!(history[0].revoked_reason.as_deref(), Some("appeal"));
    }

    #[test]
    fn target_matching_uses_uuid_or_name() {
        let uuid = PlayerId::from_bytes([5; 16]);
        let target = Target::new("Steve").with_uuid(uuid);
        assert!(target.matches(&Target::new("steve")));
        assert!(target.matches_query(&uuid.to_string()));
        assert!(target.matches_player(uuid, "Renamed"));
        assert!(!target.matches_query("Alex"));
        assert!(target.matches(&Target::new("renamed").with_uuid(uuid)));
    }
}
