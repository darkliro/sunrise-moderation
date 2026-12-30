//! Thread-safe moderation engine backing the exported [`ModerationService`].

use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use sunrise_plugin_sdk::config::ConfigStore;
use sunrise_plugin_sdk::error::{SdkError, SdkResult};
use sunrise_plugin_sdk::identity::PlayerId;

use crate::model::{ModerationState, Punishment, PunishmentKind, Target};
use crate::storage::{self, LiteBansImportStats};

/// Current wall-clock time in epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn restriction_verb(kind: PunishmentKind) -> &'static str {
    match kind {
        PunishmentKind::Ban | PunishmentKind::IpBan => "banned",
        PunishmentKind::Mute => "muted",
        PunishmentKind::Warn => "warned",
        PunishmentKind::Kick => "kicked",
    }
}

/// Shared moderation service registered in the SDK `ServiceRegistry`.
pub struct ModerationService {
    state: RwLock<ModerationState>,
    db_path: RwLock<Option<PathBuf>>,
}

impl ModerationService {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ModerationState {
                next_id: 1,
                punishments: Vec::new(),
            }),
            db_path: RwLock::new(None),
        }
    }

    #[must_use]
    pub fn with_state(state: ModerationState) -> Self {
        let mut state = state;
        if state.next_id == 0 {
            state.next_id = 1;
        }
        Self {
            state: RwLock::new(state),
            db_path: RwLock::new(None),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, ModerationState> {
        match self.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn write(&self) -> RwLockWriteGuard<'_, ModerationState> {
        match self.state.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> ModerationState {
        self.read().clone()
    }

    pub fn replace_state(&self, mut state: ModerationState) {
        if state.next_id == 0 {
            state.next_id = 1;
        }
        *self.write() = state;
    }

    fn configured_db_path(&self) -> Option<PathBuf> {
        match self.db_path.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn database_path(&self) -> Option<PathBuf> {
        self.configured_db_path()
    }

    pub fn load_from(&self, config: &dyn ConfigStore) -> SdkResult<()> {
        let state = storage::load_state(config)?;
        self.replace_state(state);
        Ok(())
    }

    /// Open `<dir>/moderation.db` in WAL mode, run migrations, and load state.
    pub fn load_from_dir(&self, dir: &Path) -> SdkResult<()> {
        let canonical = storage::ensure_confined_data_dir(dir).map_err(SdkError::ConfigError)?;
        let db_path = canonical.join(storage::DATABASE_FILE);
        storage::initialize_db(&db_path).map_err(SdkError::ConfigError)?;
        let state = storage::load_state_from_db(&db_path).map_err(SdkError::ConfigError)?;
        self.replace_state(state);
        match self.db_path.write() {
            Ok(mut guard) => *guard = Some(db_path),
            Err(poisoned) => *poisoned.into_inner() = Some(db_path),
        }
        Ok(())
    }

    pub fn persist(&self, config: &dyn ConfigStore) -> SdkResult<()> {
        let snapshot = self.snapshot();
        if let Some(db_path) = self.configured_db_path() {
            storage::save_state_to_db(&db_path, &snapshot).map_err(SdkError::ConfigError)
        } else {
            storage::save_state(config, &snapshot)
        }
    }

    pub fn import_litebans(&self, source: &Path) -> Result<LiteBansImportStats, String> {
        let Some(db_path) = self.configured_db_path() else {
            return Err("moderation database is not open".to_owned());
        };
        let stats = storage::import_litebans_db(source, &db_path)?;
        let state = storage::load_state_from_db(&db_path)?;
        self.replace_state(state);
        Ok(stats)
    }

    /// Record any punishment kind, enforcing that an active restriction is not duplicated.
    pub fn punish(
        &self,
        kind: PunishmentKind,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
        duration_ms: Option<u64>,
    ) -> Result<Punishment, String> {
        let name = target.name.trim().to_owned();
        if name.is_empty() {
            return Err("target name must not be empty".to_owned());
        }
        let actor = actor.trim();
        if actor.is_empty() {
            return Err("actor must not be empty".to_owned());
        }
        let reason = match reason.trim() {
            "" => "No reason given",
            value => value,
        };
        let expires_at_ms = match duration_ms {
            Some(duration) => {
                if duration == 0 {
                    return Err("duration must be greater than zero".to_owned());
                }
                Some(
                    now_ms
                        .checked_add(duration)
                        .ok_or_else(|| "duration is too large".to_owned())?,
                )
            }
            None => None,
        };
        let mut target = target;
        target.name = name;
        let mut state = self.write();
        if kind.is_restriction()
            && let Some(existing) = state.active_for_target(kind, &target, now_ms)
        {
            return Err(format!(
                "{} is already {} (punishment #{})",
                target.name,
                restriction_verb(kind),
                existing.id
            ));
        }
        Ok(state.record(kind, target, actor, reason, now_ms, expires_at_ms))
    }

    pub fn ban(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(PunishmentKind::Ban, target, actor, reason, now_ms, None)
    }

    pub fn tempban(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(
            PunishmentKind::Ban,
            target,
            actor,
            reason,
            now_ms,
            Some(duration_ms),
        )
    }

    pub fn mute(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(PunishmentKind::Mute, target, actor, reason, now_ms, None)
    }

    pub fn tempmute(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(
            PunishmentKind::Mute,
            target,
            actor,
            reason,
            now_ms,
            Some(duration_ms),
        )
    }

    pub fn warn(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(PunishmentKind::Warn, target, actor, reason, now_ms, None)
    }

    pub fn record_kick(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(PunishmentKind::Kick, target, actor, reason, now_ms, None)
    }

    pub fn ban_ip(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(PunishmentKind::IpBan, target, actor, reason, now_ms, None)
    }

    pub fn tempban_ip(
        &self,
        target: Target,
        actor: &str,
        reason: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Punishment, String> {
        self.punish(
            PunishmentKind::IpBan,
            target,
            actor,
            reason,
            now_ms,
            Some(duration_ms),
        )
    }

    pub fn revoke(
        &self,
        kind: PunishmentKind,
        query: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<usize, String> {
        if !kind.is_restriction() {
            return Err(format!("cannot revoke a {}", kind.as_str()));
        }
        let query = query.trim();
        if query.is_empty() {
            return Err("target name must not be empty".to_owned());
        }
        let actor = actor.trim();
        if actor.is_empty() {
            return Err("actor must not be empty".to_owned());
        }
        let reason = match reason.trim() {
            "" => "No reason given",
            value => value,
        };
        let mut state = self.write();
        let count = state.revoke_active(kind, query, actor, reason, now_ms);
        if count == 0 {
            return Err(format!("no active {} for '{query}'", kind.as_str()));
        }
        Ok(count)
    }

    pub fn unban(
        &self,
        query: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<usize, String> {
        self.revoke(PunishmentKind::Ban, query, actor, reason, now_ms)
    }

    pub fn unban_ip(
        &self,
        query: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<usize, String> {
        self.revoke(PunishmentKind::IpBan, query, actor, reason, now_ms)
    }

    pub fn unmute(
        &self,
        query: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<usize, String> {
        self.revoke(PunishmentKind::Mute, query, actor, reason, now_ms)
    }

    #[must_use]
    pub fn active_ban_at(&self, query: &str, now_ms: u64) -> Option<Punishment> {
        self.read()
            .active_for_query(PunishmentKind::Ban, query, now_ms)
            .cloned()
    }

    #[must_use]
    pub fn active_ip_ban_at(&self, ip: &str, now_ms: u64) -> Option<Punishment> {
        self.read()
            .active_for_query(PunishmentKind::IpBan, ip, now_ms)
            .cloned()
    }

    #[must_use]
    pub fn active_mute_at(&self, query: &str, now_ms: u64) -> Option<Punishment> {
        self.read()
            .active_for_query(PunishmentKind::Mute, query, now_ms)
            .cloned()
    }

    #[must_use]
    pub fn active_ban_player_at(
        &self,
        player: PlayerId,
        name: &str,
        now_ms: u64,
    ) -> Option<Punishment> {
        self.read()
            .active_for_player(PunishmentKind::Ban, player, name, now_ms)
            .cloned()
    }

    #[must_use]
    pub fn active_mute_player_at(
        &self,
        player: PlayerId,
        name: &str,
        now_ms: u64,
    ) -> Option<Punishment> {
        self.read()
            .active_for_player(PunishmentKind::Mute, player, name, now_ms)
            .cloned()
    }

    #[must_use]
    pub fn is_banned(&self, query: &str) -> bool {
        self.active_ban_at(query, now_ms()).is_some()
    }

    #[must_use]
    pub fn is_muted(&self, query: &str) -> bool {
        self.active_mute_at(query, now_ms()).is_some()
    }

    #[must_use]
    pub fn is_banned_at(&self, query: &str, now_ms: u64) -> bool {
        self.active_ban_at(query, now_ms).is_some()
    }

    #[must_use]
    pub fn is_muted_at(&self, query: &str, now_ms: u64) -> bool {
        self.active_mute_at(query, now_ms).is_some()
    }

    #[must_use]
    pub fn is_ip_banned(&self, ip: &str) -> bool {
        self.active_ip_ban_at(ip, now_ms()).is_some()
    }

    #[must_use]
    pub fn is_ip_banned_at(&self, ip: &str, now_ms: u64) -> bool {
        self.active_ip_ban_at(ip, now_ms).is_some()
    }

    #[must_use]
    pub fn is_banned_player(&self, player: PlayerId, name: &str) -> bool {
        self.active_ban_player_at(player, name, now_ms()).is_some()
    }

    #[must_use]
    pub fn is_muted_player(&self, player: PlayerId, name: &str) -> bool {
        self.active_mute_player_at(player, name, now_ms()).is_some()
    }

    #[must_use]
    pub fn is_banned_player_at(&self, player: PlayerId, name: &str, now_ms: u64) -> bool {
        self.active_ban_player_at(player, name, now_ms).is_some()
    }

    #[must_use]
    pub fn is_muted_player_at(&self, player: PlayerId, name: &str, now_ms: u64) -> bool {
        self.active_mute_player_at(player, name, now_ms).is_some()
    }

    #[must_use]
    pub fn history(&self, query: &str) -> Vec<Punishment> {
        self.read().history_for_query(query)
    }
}

impl Default for ModerationService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sunrise_plugin_sdk::config::MemoryConfigStore;

    #[test]
    fn permanent_ban_is_active_until_unbanned() {
        let service = ModerationService::new();
        let ban = match service.ban(Target::new("Griefer"), "Admin", "griefing", 100) {
            Ok(ban) => ban,
            Err(err) => panic!("ban failed: {err}"),
        };
        assert_eq!(ban.id, 1);
        assert!(service.is_banned_at("Griefer", 1_000_000));
        assert!(service.is_banned_at("griefer", 1_000_000));
        assert_eq!(service.unban("GRIEFER", "Mod", "appeal", 200), Ok(1));
        assert!(!service.is_banned_at("Griefer", 300));
        assert!(service.unban("Griefer", "Mod", "again", 400).is_err());
    }

    #[test]
    fn tempban_expires_at_deadline() {
        let service = ModerationService::new();
        assert!(
            service
                .tempban(Target::new("Griefer"), "Admin", "cooldown", 1_000, 5_000)
                .is_ok()
        );
        assert!(service.is_banned_at("Griefer", 1_000));
        assert!(service.is_banned_at("Griefer", 5_999));
        assert!(!service.is_banned_at("Griefer", 6_000));
        assert!(
            service
                .tempban(Target::new("Griefer"), "Admin", "again", 10_000, 1_000)
                .is_ok()
        );
    }

    #[test]
    fn duplicate_active_restriction_is_rejected() {
        let service = ModerationService::new();
        assert!(
            service
                .ban(Target::new("Griefer"), "Admin", "one", 100)
                .is_ok()
        );
        assert!(
            service
                .ban(Target::new("Griefer"), "Admin", "two", 200)
                .is_err()
        );
        assert!(
            service
                .mute(Target::new("Griefer"), "Admin", "mute", 200)
                .is_ok()
        );
        assert!(
            service
                .mute(Target::new("griefer"), "Admin", "mute2", 300)
                .is_err()
        );
    }

    #[test]
    fn mute_and_tempmute_follow_same_lifecycle() {
        let service = ModerationService::new();
        assert!(
            service
                .mute(Target::new("Chatter"), "Mod", "spam", 100)
                .is_ok()
        );
        assert!(service.is_muted_at("Chatter", 1_000));
        assert_eq!(service.unmute("Chatter", "Mod", "appeal", 200), Ok(1));
        assert!(!service.is_muted_at("Chatter", 300));
        assert!(
            service
                .tempmute(Target::new("Chatter"), "Mod", "caps", 1_000, 2_000)
                .is_ok()
        );
        assert!(service.is_muted_at("Chatter", 2_999));
        assert!(!service.is_muted_at("Chatter", 3_000));
    }

    #[test]
    fn warns_and_kicks_accumulate_in_history() {
        let service = ModerationService::new();
        assert!(
            service
                .warn(Target::new("Player"), "Mod", "first", 100)
                .is_ok()
        );
        assert!(
            service
                .warn(Target::new("Player"), "Mod", "second", 200)
                .is_ok()
        );
        assert!(
            service
                .record_kick(Target::new("Player"), "Mod", "afk", 300)
                .is_ok()
        );
        assert!(
            service
                .ban(Target::new("Player"), "Admin", "third strike", 400)
                .is_ok()
        );
        let history = service.history("player");
        assert_eq!(history.len(), 4);
        assert_eq!(history[0].kind, PunishmentKind::Warn);
        assert_eq!(history[1].kind, PunishmentKind::Warn);
        assert_eq!(history[2].kind, PunishmentKind::Kick);
        assert_eq!(history[3].kind, PunishmentKind::Ban);
    }

    #[test]
    fn player_lookup_matches_uuid_or_name() {
        let service = ModerationService::new();
        let id = PlayerId::from_bytes([3; 16]);
        assert!(
            service
                .ban(Target::new("Steve").with_uuid(id), "Admin", "cheating", 100)
                .is_ok()
        );
        assert!(service.is_banned_player_at(id, "Renamed", 200));
        assert!(service.is_banned_player_at(PlayerId::from_bytes([4; 16]), "steve", 200));
        assert!(!service.is_banned_player_at(PlayerId::from_bytes([4; 16]), "Alex", 200));
        assert!(service.is_banned_at(&id.to_string(), 200));
    }

    #[test]
    fn load_and_persist_roundtrip_through_config_store() {
        let source = ModerationService::new();
        assert!(
            source
                .ban(Target::new("Griefer"), "Admin", "griefing", 100)
                .is_ok()
        );
        assert!(
            source
                .warn(Target::new("Griefer"), "Mod", "warning", 150)
                .is_ok()
        );
        let config = MemoryConfigStore::new();
        assert!(source.persist(&config).is_ok());

        let loaded = ModerationService::new();
        assert!(loaded.load_from(&config).is_ok());
        assert_eq!(loaded.snapshot(), source.snapshot());
        assert!(loaded.is_banned_at("Griefer", 1_000));
    }
}
