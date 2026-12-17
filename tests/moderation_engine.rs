//! Command-layer and engine integration tests using an in-memory host.

use std::collections::{BTreeMap, BTreeSet};

use sunrise_moderation::commands::{self, CommandHost};
use sunrise_moderation::engine::ModerationService;
use sunrise_moderation::model::{PunishmentKind, Target};
use sunrise_moderation::storage::load_state;
use sunrise_plugin_sdk::config::MemoryConfigStore;
use sunrise_plugin_sdk::identity::PlayerId;

struct FakeHost {
    targets: BTreeMap<String, Target>,
    online: BTreeSet<String>,
    kicked: Vec<(String, String)>,
    broadcasts: Vec<String>,
    storage: MemoryConfigStore,
}

impl FakeHost {
    fn new() -> Self {
        Self {
            targets: BTreeMap::new(),
            online: BTreeSet::new(),
            kicked: Vec::new(),
            broadcasts: Vec::new(),
            storage: MemoryConfigStore::new(),
        }
    }

    fn with_target(mut self, query: &str, target: Target) -> Self {
        self.targets.insert(query.to_ascii_lowercase(), target);
        self
    }

    fn online(&mut self, name: &str) {
        self.online.insert(name.to_ascii_lowercase());
    }
}

impl CommandHost for FakeHost {
    fn resolve_target(&mut self, query: &str) -> Target {
        self.targets
            .get(&query.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| Target::new(query))
    }

    fn kick_online(&mut self, target: &Target, message: &str) -> bool {
        if self.online.contains(&target.name.to_ascii_lowercase()) {
            self.kicked.push((target.name.clone(), message.to_owned()));
            true
        } else {
            false
        }
    }

    fn broadcast(&mut self, message: &str) {
        self.broadcasts.push(message.to_owned());
    }

    fn persist(&mut self, service: &ModerationService) -> Result<(), String> {
        service
            .persist(&self.storage)
            .map_err(|err| err.to_string())
    }
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn run(
    service: &ModerationService,
    host: &mut FakeHost,
    command: &str,
    values: &[&str],
    actor: &str,
    now_ms: u64,
) -> commands::CommandOutput {
    commands::dispatch(command, &args(values), actor, service, host, now_ms)
}

#[test]
fn ban_tempban_unban_flow_persists_and_shows_history() {
    let service = ModerationService::new();
    let mut host = FakeHost::new().with_target(
        "Steve",
        Target::new("Steve").with_uuid(PlayerId::from_bytes([7; 16])),
    );
    host.online("Steve");

    let output = run(
        &service,
        &mut host,
        "ban",
        &["Steve", "griefing"],
        "Admin",
        1_000,
    );
    assert!(output.ok, "{output:?}");
    assert!(output.changed);
    assert!(
        output.messages[0].contains("Banned Steve by Admin: griefing"),
        "{output:?}"
    );
    assert_eq!(host.kicked.len(), 1);
    assert!(service.is_banned_at("Steve", 2_000));
    assert!(service.is_banned_player_at(PlayerId::from_bytes([7; 16]), "Renamed", 2_000));

    let persisted = load_state(&host.storage);
    assert!(persisted.is_ok());
    if let Ok(state) = persisted {
        assert_eq!(state.punishments.len(), 1);
        assert_eq!(state.punishments[0].kind, PunishmentKind::Ban);
    }

    let duplicate = run(
        &service,
        &mut host,
        "ban",
        &["Steve", "again"],
        "Admin",
        2_000,
    );
    assert!(!duplicate.ok);
    assert!(duplicate.messages[0].contains("already banned"));

    let unbanned = run(
        &service,
        &mut host,
        "unban",
        &["Steve", "appeal"],
        "Mod",
        3_000,
    );
    assert!(unbanned.ok, "{unbanned:?}");
    assert!(!service.is_banned_at("Steve", 4_000));

    let tempban = run(
        &service,
        &mut host,
        "tempban",
        &["Steve", "10m", "timeout"],
        "Admin",
        5_000,
    );
    assert!(tempban.ok, "{tempban:?}");
    assert!(tempban.messages[0].contains("for 10m"), "{tempban:?}");
    assert!(service.is_banned_at("Steve", 604_999));
    assert!(!service.is_banned_at("Steve", 605_000));

    let history = run(&service, &mut host, "history", &["Steve"], "Mod", 6_000);
    assert!(history.ok);
    let joined = history.messages.join("\n");
    assert!(joined.contains("2 entries"), "{joined}");
    assert!(joined.contains("ban"), "{joined}");
    assert!(joined.contains("revoked by Mod: appeal"), "{joined}");
    assert!(joined.contains("griefing"), "{joined}");
    assert!(joined.contains("active until"), "{joined}");
}

#[test]
fn mute_tempmute_unmute_and_warn_commands() {
    let service = ModerationService::new();
    let mut host = FakeHost::new();
    let muted = run(
        &service,
        &mut host,
        "mute",
        &["Chatter", "spam"],
        "Mod",
        1_000,
    );
    assert!(muted.ok, "{muted:?}");
    assert!(service.is_muted_at("Chatter", 2_000));

    let unmuted = run(&service, &mut host, "unmute", &["Chatter"], "Mod", 3_000);
    assert!(unmuted.ok, "{unmuted:?}");
    assert!(!service.is_muted_at("Chatter", 4_000));

    let tempmute = run(
        &service,
        &mut host,
        "tempmute",
        &["Chatter", "1h", "caps"],
        "Mod",
        10_000,
    );
    assert!(tempmute.ok, "{tempmute:?}");
    assert!(tempmute.messages[0].contains("for 1h"), "{tempmute:?}");
    assert!(service.is_muted_at("Chatter", 3_609_999));
    assert!(!service.is_muted_at("Chatter", 3_610_000));

    let warn = run(
        &service,
        &mut host,
        "warn",
        &["Chatter", "rude"],
        "Mod",
        20_000,
    );
    assert!(warn.ok, "{warn:?}");
    assert!(warn.messages[0].contains("Warned Chatter by Mod: rude"));
    let history = service.history("Chatter");
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].kind, PunishmentKind::Mute);
    assert_eq!(history[1].kind, PunishmentKind::Mute);
    assert_eq!(history[2].kind, PunishmentKind::Warn);
    assert!(history[0].revoked);
    assert!(!history[1].revoked);
    assert!(!history[2].revoked);
}

#[test]
fn kick_requires_online_player_and_records_history() {
    let service = ModerationService::new();
    let mut host = FakeHost::new();
    let offline = run(&service, &mut host, "kick", &["Ghost", "afk"], "Mod", 1_000);
    assert!(!offline.ok);
    assert!(offline.messages[0].contains("not online"), "{offline:?}");
    assert!(service.history("Ghost").is_empty());

    host.online("Alex");
    let kicked = run(&service, &mut host, "kick", &["Alex", "afk"], "Mod", 2_000);
    assert!(kicked.ok, "{kicked:?}");
    assert!(kicked.messages[0].contains("Kicked Alex by Mod: afk"));
    assert_eq!(host.kicked.len(), 1);
    let history = service.history("Alex");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, PunishmentKind::Kick);
}

#[test]
fn command_errors_cover_bad_input_and_unknown_commands() {
    let service = ModerationService::new();
    let mut host = FakeHost::new();
    assert!(!run(&service, &mut host, "ban", &[], "Admin", 1).ok);
    assert!(
        !run(
            &service,
            &mut host,
            "tempban",
            &["Steve", "10x"],
            "Admin",
            1
        )
        .ok
    );
    assert!(!run(&service, &mut host, "tempmute", &["Steve"], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "unban", &["Nobody"], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "unmute", &["Nobody"], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "warn", &[], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "kick", &[], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "history", &[], "Mod", 1).ok);
    assert!(!run(&service, &mut host, "bogus", &[], "Mod", 1).ok);
    let empty_history = run(&service, &mut host, "history", &["Nobody"], "Mod", 1);
    assert!(empty_history.ok);
    assert!(empty_history.messages[0].contains("No moderation history"));
}
