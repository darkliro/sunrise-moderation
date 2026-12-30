//! Chat-mute enforcement, IP bans, SQLite WAL, LiteBans import, and crash restart.

use sunrise_moderation::engine::ModerationService;
use sunrise_moderation::{PLUGIN_NAME, SunriseModerationPlugin};
use sunrise_plugin_sdk::actor::{CommandActor, VecMessageSink};
use sunrise_plugin_sdk::component::Component;
use sunrise_plugin_sdk::event::{dispatch_event, dispatch_event_observe};
use sunrise_plugin_sdk::events::player::{AsyncChatEvent, PlayerJoinEvent, PlayerQuitEvent};
use sunrise_plugin_sdk::identity::{PlayerId, WorldId};
use sunrise_plugin_sdk::live_host::LiveServerHost;
use sunrise_plugin_sdk::manager::PluginManager;
use sunrise_plugin_sdk::player::MockPlayer;
use sunrise_plugin_sdk::plugin::CommandResult;
use sunrise_plugin_sdk::spatial::Location;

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

fn enable(data_dir: &std::path::Path) -> Option<(LiveServerHost, PluginManager)> {
    let mut host = LiveServerHost::new();
    host.server_mut().set_data_dir(data_dir);
    let mut manager = PluginManager::new();
    if manager
        .register(Box::new(SunriseModerationPlugin::new()))
        .is_err()
    {
        return None;
    }
    if manager.enable_plugin(PLUGIN_NAME, &mut host).is_err() {
        return None;
    }
    Some((host, manager))
}

#[test]
fn chat_mutes_ip_bans_and_litebans_import_work_and_survive_crash() {
    let data_dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(err) => panic!("{err}"),
    };
    let world = match WorldId::new("overworld") {
        Ok(world) => world,
        Err(err) => panic!("{err}"),
    };
    let location = Location::at(world, 0.0, 64.0, 0.0);
    let alex_id = PlayerId::from_bytes([4; 16]);
    let source_path = data_dir.path().join("litebans-source.db");
    {
        let source = match rusqlite::Connection::open(&source_path) {
            Ok(conn) => conn,
            Err(err) => panic!("{err}"),
        };
        let setup = "CREATE TABLE litebans_bans (
            id INTEGER PRIMARY KEY, uuid TEXT, ip TEXT, reason TEXT,
            banned_by_name TEXT, time INTEGER, until INTEGER, active INTEGER
        );
        CREATE TABLE litebans_mutes (
            id INTEGER PRIMARY KEY, uuid TEXT, reason TEXT,
            muted_by_name TEXT, time INTEGER, until INTEGER
        );
        INSERT INTO litebans_bans VALUES
            (1, '22222222-2222-2222-2222-222222222222', NULL, 'legacy ban', 'Admin', 1700000000000, 0, 1);
        INSERT INTO litebans_mutes VALUES
            (1, '22222222-2222-2222-2222-222222222222', 'legacy mute', 'Mod', 1700000001000, 0);";
        if let Err(err) = source.execute_batch(setup) {
            panic!("{err}");
        }
    }
    {
        let Some((mut host, manager)) = enable(data_dir.path()) else {
            panic!("plugin failed to enable");
        };
        let mut alex = MockPlayer::new(alex_id, "Alex", location.clone());
        alex.set_ip_address(Some("10.0.0.5".to_owned()));
        host.server_mut().add_player(alex);
        let console = CommandActor::console();
        let (result, _) = dispatch(&mut host, &console, "/banip 10.0.0.5 proxy abuse");
        assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
        let service = match host.services().get::<ModerationService>() {
            Some(service) => service.clone(),
            None => panic!("service missing"),
        };
        assert!(service.is_ip_banned("10.0.0.5"));
        let mut join = PlayerJoinEvent {
            player: alex_id,
            join_message: None,
        };
        if dispatch_event_observe(&mut host, &mut join).is_err() {
            panic!("join dispatch failed");
        }
        assert!(
            host.server()
                .mock_player(alex_id)
                .is_some_and(|player| player.kick_reason().is_some())
        );
        let (result, _) = dispatch(&mut host, &console, "/unbanip 10.0.0.5 appeal");
        assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
        assert!(!service.is_ip_banned("10.0.0.5"));

        let (result, _) = dispatch(&mut host, &console, "/mute Alex spam");
        assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");
        let mut chat = AsyncChatEvent {
            player: alex_id,
            message: Component::text("hello"),
            original_message: Component::text("hello"),
            viewers: Vec::new(),
            renderer: None,
            cancelled: false,
        };
        if dispatch_event(&mut host, &mut chat).is_err() {
            panic!("chat dispatch failed");
        }
        assert!(chat.cancelled);
        let (result, _) = dispatch(&mut host, &console, "/unmute Alex");
        assert!(matches!(result, Some(CommandResult::Ok(_))), "{result:?}");

        let source = source_path.display().to_string();
        let (result, messages) =
            dispatch(&mut host, &console, &format!("/moderation import {source}"));
        assert!(
            matches!(result, Some(CommandResult::Ok(_))),
            "{result:?} {messages:?}"
        );
        let imported = service.history("22222222-2222-2222-2222-222222222222");
        assert!(
            imported.iter().any(|entry| entry.reason == "legacy ban"),
            "{imported:?}"
        );

        let mut quit = PlayerQuitEvent {
            player: alex_id,
            quit_message: None,
        };
        let _ = dispatch_event_observe(&mut host, &mut quit);
        drop(host);
        drop(manager);
    }
    let Some((host, manager)) = enable(data_dir.path()) else {
        panic!("plugin failed to re-enable after crash");
    };
    let service = match host.services().get::<ModerationService>() {
        Some(service) => service,
        None => panic!("service missing after restart"),
    };
    assert!(service.is_muted("22222222-2222-2222-2222-222222222222"));
    assert!(service.is_banned("22222222-2222-2222-2222-222222222222"));
    let database = data_dir.path().join(PLUGIN_NAME).join("moderation.db");
    assert!(database.exists());
    drop(host);
    drop(manager);
}
