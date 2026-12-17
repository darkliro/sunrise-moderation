//! End-to-end lifecycle, permission gating, event, and persistence tests.

use sunrise_moderation::engine::ModerationService;
use sunrise_moderation::model::PunishmentKind;
use sunrise_moderation::{
    ADMIN_PERMISSION, BAN_PERMISSION, HISTORY_PERMISSION, MUTE_PERMISSION, PLUGIN_NAME,
    SunriseModerationPlugin,
};
use sunrise_plugin_sdk::actor::{CommandActor, VecMessageSink};
use sunrise_plugin_sdk::component::Component;
use sunrise_plugin_sdk::config::ConfigStore;
use sunrise_plugin_sdk::event::dispatch_event_observe;
use sunrise_plugin_sdk::events::player::{AsyncPlayerPreLoginEvent, LoginResult, PlayerQuitEvent};
use sunrise_plugin_sdk::identity::{PlayerId, PlayerRef, WorldId};
use sunrise_plugin_sdk::live_host::LiveServerHost;
use sunrise_plugin_sdk::manager::{PluginManager, PluginState};
use sunrise_plugin_sdk::permission::{MapPermissionProvider, Tristate};
use sunrise_plugin_sdk::player::MockPlayer;
use sunrise_plugin_sdk::plugin::CommandResult;
use sunrise_plugin_sdk::spatial::Location;

const STATE_KEY: &str = "sunrise-moderation/state.dat";

fn dispatch(
    host: &mut LiveServerHost,
    actor: &CommandActor,
    line: &str,
) -> (Option<CommandResult>, Vec<String>) {
    let dispatcher = std::mem::take(host.commands_mut());
    let mut sink = VecMessageSink::new();
    let result = dispatcher.dispatch(actor, host, line, &mut sink).ok();
    *host.commands_mut() = dispatcher;
    (result, sink.messages().to_vec())
}

fn actor(id: PlayerId, name: &str, location: Location) -> CommandActor {
    CommandActor::player(PlayerRef::new(id, name), Some(location))
}

#[test]
fn lifecycle_permission_gating_events_and_persistence() {
    let mut host = LiveServerHost::new();
    host.server_mut()
        .set_permission_provider(Box::new(MapPermissionProvider::new()));
    let world = match WorldId::new("overworld") {
        Ok(world) => world,
        Err(err) => panic!("{err}"),
    };
    let location = Location::at(world, 0.0, 64.0, 0.0);
    let steve_id = PlayerId::from_bytes([1; 16]);
    let mod_id = PlayerId::from_bytes([2; 16]);
    let alex_id = PlayerId::from_bytes([3; 16]);
    host.server_mut()
        .add_player(MockPlayer::new(steve_id, "Steve", location.clone()));
    host.server_mut()
        .add_player(MockPlayer::new(mod_id, "Mod", location.clone()));
    host.server_mut()
        .add_player(MockPlayer::new(alex_id, "Alex", location.clone()));
    let steve = actor(steve_id, "Steve", location.clone());
    let moderator = actor(mod_id, "Mod", location);

    let mut manager = PluginManager::new();
    let plugin = SunriseModerationPlugin::new();
    let service = plugin.service();
    assert!(manager.register(Box::new(plugin)).is_ok());
    assert!(manager.enable_plugin(PLUGIN_NAME, &mut host).is_ok());
    assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Enabled));
    assert_eq!(
        host.services()
            .require::<ModerationService>()
            .map(|registered| std::sync::Arc::ptr_eq(&registered, &service)),
        Ok(true)
    );

    let (result, messages) = dispatch(&mut host, &steve, "/ban Griefer griefing");
    assert!(
        matches!(result, Some(CommandResult::Denied(_))),
        "{result:?}"
    );
    assert!(
        messages.join("\n").contains("do not have permission"),
        "{messages:?}"
    );
    assert!(!service.is_banned("Griefer"));

    let mut perms = MapPermissionProvider::new();
    perms.set(steve_id, BAN_PERMISSION, Tristate::True);
    perms.set(steve_id, MUTE_PERMISSION, Tristate::True);
    perms.set(steve_id, HISTORY_PERMISSION, Tristate::True);
    perms.set(mod_id, ADMIN_PERMISSION, Tristate::True);
    host.server_mut().set_permission_provider(Box::new(perms));

    let (result, messages) = dispatch(&mut host, &steve, "/ban Griefer griefing");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    assert!(
        messages
            .join("\n")
            .contains("Banned Griefer by Steve: griefing"),
        "{messages:?}"
    );
    assert!(service.is_banned("Griefer"));

    let (result, _) = dispatch(&mut host, &steve, "/mute Griefer spam");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    assert!(service.is_muted("Griefer"));

    let (result, _) = dispatch(&mut host, &moderator, "/warn Griefer rude");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    let (result, _) = dispatch(&mut host, &moderator, "/kick Alex afk");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    let alex_history = service.history("Alex");
    assert_eq!(alex_history.len(), 1);
    assert_eq!(alex_history[0].kind, PunishmentKind::Kick);

    let (result, _) = dispatch(&mut host, &moderator, "/unban Griefer appeal");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    assert!(!service.is_banned("Griefer"));

    let (result, messages) = dispatch(&mut host, &moderator, "/history Griefer");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    let joined = messages.join("\n");
    assert!(joined.contains("3 entries"), "{joined}");
    assert!(joined.contains("revoked by Mod: appeal"), "{joined}");
    assert!(joined.contains("mute"), "{joined}");
    assert!(joined.contains("warn"), "{joined}");

    let (result, _) = dispatch(&mut host, &moderator, "/tempban Griefer 10m repeat offense");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    let mut pre_login = AsyncPlayerPreLoginEvent {
        player: PlayerId::from_bytes([9; 16]),
        name: "Griefer".to_owned(),
        result: LoginResult::Allowed,
        kick_message: Component::text(""),
    };
    assert!(dispatch_event_observe(&mut host, &mut pre_login).is_ok());
    assert_eq!(pre_login.result, LoginResult::KickBanned);
    assert_eq!(
        pre_login.kick_message,
        Component::text("You are banned from this server: repeat offense")
    );

    let mut quit = PlayerQuitEvent {
        player: steve_id,
        quit_message: None,
    };
    assert!(dispatch_event_observe(&mut host, &mut quit).is_ok());
    let raw_before_disable = host.server().config().load_raw(STATE_KEY);
    assert!(
        matches!(raw_before_disable, Ok(Some(_))),
        "{raw_before_disable:?}"
    );

    assert!(manager.disable_plugin(PLUGIN_NAME, &mut host).is_ok());
    assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Disabled));
    let raw = host.server().config().load_raw(STATE_KEY);
    let Some(raw) = raw.ok().flatten() else {
        panic!("state was not persisted on disable");
    };
    assert!(raw.contains("Griefer"), "{raw}");
    assert!(raw.contains("repeat%20offense"), "{raw}");

    let mut host2 = LiveServerHost::new();
    assert!(
        host2
            .server_mut()
            .config_mut()
            .save_raw(STATE_KEY, &raw)
            .is_ok()
    );
    let mut manager2 = PluginManager::new();
    assert!(
        manager2
            .register(Box::new(SunriseModerationPlugin::new()))
            .is_ok()
    );
    assert!(manager2.enable_plugin(PLUGIN_NAME, &mut host2).is_ok());
    let Some(reloaded) = host2.services().get::<ModerationService>() else {
        panic!("service missing after reload");
    };
    assert!(reloaded.is_muted("Griefer"));
    assert!(reloaded.is_banned("Griefer"));
    assert_eq!(reloaded.history("Griefer").len(), 4);
    assert!(manager2.disable_plugin(PLUGIN_NAME, &mut host2).is_ok());
}

#[test]
fn console_is_always_allowed_and_tempban_requires_duration() {
    let mut host = LiveServerHost::new();
    let mut manager = PluginManager::new();
    assert!(
        manager
            .register(Box::new(SunriseModerationPlugin::new()))
            .is_ok()
    );
    assert!(manager.enable_plugin(PLUGIN_NAME, &mut host).is_ok());

    let console = CommandActor::console();
    let (result, messages) = dispatch(&mut host, &console, "/tempban ConsoleTarget 5m spam");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
    assert!(
        messages.join("\n").contains("Banned ConsoleTarget for 5m"),
        "{messages:?}"
    );
    let (result, messages) = dispatch(&mut host, &console, "/tempban ConsoleTarget");
    assert!(
        !matches!(result, Some(CommandResult::Ok(_))),
        "{result:?} {messages:?}"
    );
    let (result, _) = dispatch(&mut host, &console, "/warn ConsoleTarget");
    assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");

    assert!(manager.disable_plugin(PLUGIN_NAME, &mut host).is_ok());
}
