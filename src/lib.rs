#![forbid(unsafe_code)]
//! sunrise-moderation - clean-room LiteBans-compatible moderation plugin for Sunrise SDK 8.2.0.

pub mod commands;
pub mod engine;
pub mod model;
pub mod storage;

use std::path::Path;
use std::sync::Arc;

use sunrise_plugin_sdk::actor::{CommandActor, MessageSink};
use sunrise_plugin_sdk::brigadier::ArgumentType;
use sunrise_plugin_sdk::command::{ArgSpec, CommandContext, CommandSpec};
use sunrise_plugin_sdk::component::Component;
use sunrise_plugin_sdk::config::ScopedConfigStore;
use sunrise_plugin_sdk::event::EventPriority;
use sunrise_plugin_sdk::events::player::{
    AsyncChatEvent, AsyncPlayerPreLoginEvent, LoginResult, PlayerJoinEvent, PlayerQuitEvent,
};
use sunrise_plugin_sdk::identity::PlayerId;
use sunrise_plugin_sdk::manager::{Plugin, PluginContext};
use sunrise_plugin_sdk::plugin::{ApiVersion, CommandResult, PluginMeta};
use sunrise_plugin_sdk::prelude::*;

pub use commands::{CommandHost, CommandOutput};
pub use engine::{ModerationService, now_ms};
pub use model::{
    ModerationState, Punishment, PunishmentKind, Target, format_duration, parse_duration,
};
pub use storage::{LiteBansImportStats, load_state, parse_state, save_state, serialize_state};

pub const PLUGIN_NAME: &str = "sunrise-moderation";
pub const BAN_PERMISSION: &str = "sunrise.mod.ban";
pub const MUTE_PERMISSION: &str = "sunrise.mod.mute";
pub const WARN_PERMISSION: &str = "sunrise.mod.warn";
pub const KICK_PERMISSION: &str = "sunrise.mod.kick";
pub const HISTORY_PERMISSION: &str = "sunrise.mod.history";
pub const ADMIN_PERMISSION: &str = "sunrise.mod.admin";

#[must_use]
pub fn plugin_meta() -> PluginMeta {
    PluginMeta::new(PLUGIN_NAME, env!("CARGO_PKG_VERSION")).with_api_version(ApiVersion::new(8, 0))
}

struct ServerCommandHost<'a> {
    server: &'a mut dyn ServerContext,
}

impl CommandHost for ServerCommandHost<'_> {
    fn resolve_target(&mut self, query: &str) -> Target {
        let trimmed = query.trim();
        if let Ok(id) = PlayerId::parse_str(trimmed) {
            let online_name = self
                .server
                .online_players()
                .into_iter()
                .find(|player| player.id == id)
                .map(|player| player.name);
            let name = online_name
                .or_else(|| {
                    self.server
                        .offline_player(id)
                        .and_then(|player| player.name().map(str::to_owned))
                })
                .unwrap_or_else(|| trimmed.to_owned());
            return Target::new(name).with_uuid(id);
        }
        if let Some(id) = self.server.player_by_name(trimmed) {
            let name = self
                .server
                .online_players()
                .into_iter()
                .find(|player| player.id == id)
                .map_or_else(|| trimmed.to_owned(), |player| player.name);
            return Target::new(name).with_uuid(id);
        }
        if let Some(offline) = self.server.offline_player_by_name(trimmed) {
            let name = offline.name().unwrap_or(trimmed).to_owned();
            let id = offline.id();
            return Target::new(name).with_uuid(id);
        }
        Target::new(trimmed)
    }

    fn kick_online(&mut self, target: &Target, message: &str) -> bool {
        let online = self.server.online_players();
        let id = target
            .uuid
            .filter(|id| online.iter().any(|player| player.id == *id))
            .or_else(|| {
                online
                    .iter()
                    .find(|player| player.name.eq_ignore_ascii_case(&target.name))
                    .map(|player| player.id)
            })
            .or_else(|| self.server.player_by_name(&target.name));
        let Some(id) = id else {
            return false;
        };
        let component = Component::text(message);
        let mut kicked = false;
        self.server.with_player(id, &mut |player| {
            player.kick(&component);
            kicked = true;
        });
        kicked
    }

    fn broadcast(&mut self, message: &str) {
        self.server.broadcast(&Component::text(message));
    }

    fn persist(&mut self, service: &ModerationService) -> Result<(), String> {
        let config = ScopedConfigStore::new(self.server.config(), PLUGIN_NAME);
        service.persist(&config).map_err(|err| err.to_string())
    }

    fn kick_ip(&mut self, ip: &str, message: &str) -> usize {
        let online_ids: Vec<PlayerId> = self
            .server
            .online_players()
            .into_iter()
            .map(|player| player.id)
            .collect();
        let mut targets = Vec::new();
        for id in online_ids {
            let mut matches = false;
            self.server.with_player(id, &mut |online| {
                matches = online
                    .ip_address()
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(ip));
            });
            if matches {
                targets.push(id);
            }
        }
        let component = Component::text(message);
        let mut kicked = 0usize;
        for id in targets {
            self.server.with_player(id, &mut |online| {
                online.kick(&component);
                kicked += 1;
            });
        }
        kicked
    }

    fn import_litebans(
        &mut self,
        service: &ModerationService,
        source: &Path,
    ) -> Result<LiteBansImportStats, String> {
        service.import_litebans(source)
    }
}

fn reason_args() -> ArgSpec {
    ArgSpec::optional("reason").with_type(ArgumentType::GreedyString)
}

fn player_arg() -> ArgSpec {
    ArgSpec::optional("player")
}

fn register_moderation_command(
    ctx: &mut PluginContext<'_>,
    service: &Arc<ModerationService>,
    name: &'static str,
    description: &'static str,
    usage: &'static str,
    required_permission: &'static str,
    args: Vec<ArgSpec>,
) -> SdkResult<()> {
    let mut spec = CommandSpec::new(name).description(description).usage(usage);
    for arg in args {
        spec = spec.arg(arg);
    }
    let service = Arc::clone(service);
    ctx.register_command(
        spec,
        Box::new(
            move |ctx: &CommandContext<'_>,
                  server: &mut dyn ServerContext,
                  sink: &mut dyn MessageSink| {
                if ctx.args.is_empty() {
                    sink.send_message(usage);
                    return CommandResult::Ok(Some(usage.to_owned()));
                }
                let actor: &CommandActor = ctx.actor;
                let allowed =
                    actor.has_permission(server.permissions(), required_permission)
                        || actor.has_permission(server.permissions(), ADMIN_PERMISSION);
                if !allowed {
                    sink.send_message(&format!(
                        "You do not have permission to run this command (requires '{required_permission}')."
                    ));
                    return CommandResult::Denied(required_permission.to_owned());
                }
                let mut host = ServerCommandHost { server };
                let output = commands::dispatch(
                    ctx.label,
                    ctx.args,
                    actor.name(),
                    &service,
                    &mut host,
                    now_ms(),
                );
                for line in &output.messages {
                    sink.send_message(line);
                }
                if output.ok {
                    CommandResult::Ok(output.messages.last().cloned())
                } else {
                    CommandResult::Error(output.messages.join("; "))
                }
            },
        ),
    )?;
    Ok(())
}

pub struct SunriseModerationPlugin {
    meta: PluginMeta,
    service: Arc<ModerationService>,
}

impl SunriseModerationPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self {
            meta: plugin_meta(),
            service: Arc::new(ModerationService::new()),
        }
    }

    #[must_use]
    pub fn service(&self) -> Arc<ModerationService> {
        Arc::clone(&self.service)
    }
}

impl Default for SunriseModerationPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl Plugin for SunriseModerationPlugin {
    fn meta(&self) -> &PluginMeta {
        &self.meta
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> SdkResult<()> {
        let data_dir = ctx.data_dir();
        if let Err(err) = self.service.load_from_dir(&data_dir) {
            ctx.logger().error(
                PLUGIN_NAME,
                &format!("failed to load moderation state: {err}"),
            );
            return Err(err);
        }
        ctx.register_service(Arc::clone(&self.service))?;

        let login_service = Arc::clone(&self.service);
        ctx.subscribe::<AsyncPlayerPreLoginEvent>(EventPriority::Normal, move |event, _server| {
            if let Some(ban) =
                login_service.active_ban_player_at(event.player, &event.name, now_ms())
            {
                event.result = LoginResult::KickBanned;
                event.kick_message =
                    Component::text(format!("You are banned from this server: {}", ban.reason));
            }
        });

        let chat_service = Arc::clone(&self.service);
        ctx.subscribe::<AsyncChatEvent>(EventPriority::High, move |event, server| {
            let mut name = String::new();
            server.with_player(event.player, &mut |player| {
                name = player.name().to_owned();
            });
            if let Some(mute) = chat_service.active_mute_player_at(event.player, &name, now_ms()) {
                event.cancelled = true;
                let message = Component::text(format!("You are muted: {}", mute.reason));
                server.with_player(event.player, &mut |player| {
                    player.send_component(&message);
                });
            }
        });

        let join_service = Arc::clone(&self.service);
        ctx.subscribe::<PlayerJoinEvent>(EventPriority::Normal, move |event, server| {
            let mut ip = None;
            server.with_player(event.player, &mut |player| {
                ip = player.ip_address().map(str::to_owned);
            });
            let Some(ip) = ip else {
                return;
            };
            if let Some(ban) = join_service.active_ip_ban_at(&ip, now_ms()) {
                let message = Component::text(format!(
                    "Your IP is banned from this server: {}",
                    ban.reason
                ));
                server.with_player(event.player, &mut |player| {
                    player.kick(&message);
                });
            }
        });

        let quit_service = Arc::clone(&self.service);
        ctx.subscribe::<PlayerQuitEvent>(EventPriority::Normal, move |_event, server| {
            let config = ScopedConfigStore::new(server.config(), PLUGIN_NAME);
            if let Err(err) = quit_service.persist(&config) {
                server.logger().error(
                    PLUGIN_NAME,
                    &format!("failed to save moderation state: {err}"),
                );
            }
        });

        register_moderation_command(
            ctx,
            &self.service,
            "ban",
            "Permanently ban a player",
            "/ban <player> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "tempban",
            "Temporarily ban a player",
            "/tempban <player> <duration> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), ArgSpec::optional("duration"), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "unban",
            "Revoke active bans for a player",
            "/unban <player> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "banip",
            "Permanently ban an IP address",
            "/banip <ip> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "tempbanip",
            "Temporarily ban an IP address",
            "/tempbanip <ip> <duration> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), ArgSpec::optional("duration"), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "unbanip",
            "Revoke active IP bans",
            "/unbanip <ip> [reason]",
            BAN_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "mute",
            "Permanently mute a player",
            "/mute <player> [reason]",
            MUTE_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "tempmute",
            "Temporarily mute a player",
            "/tempmute <player> <duration> [reason]",
            MUTE_PERMISSION,
            vec![player_arg(), ArgSpec::optional("duration"), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "unmute",
            "Revoke active mutes for a player",
            "/unmute <player> [reason]",
            MUTE_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "warn",
            "Warn a player",
            "/warn <player> [reason]",
            WARN_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "kick",
            "Kick an online player",
            "/kick <player> [reason]",
            KICK_PERMISSION,
            vec![player_arg(), reason_args()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "history",
            "Show moderation history for a player",
            "/history <player>",
            HISTORY_PERMISSION,
            vec![player_arg()],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "moderation",
            "Moderation administration commands",
            "/moderation import <path>",
            ADMIN_PERMISSION,
            vec![
                ArgSpec::optional("action"),
                ArgSpec::optional("path").with_type(ArgumentType::GreedyString),
            ],
        )?;
        register_moderation_command(
            ctx,
            &self.service,
            "importlitebans",
            "Import bans, mutes, warnings and kicks from a LiteBans SQLite database",
            "/importlitebans <path>",
            ADMIN_PERMISSION,
            vec![ArgSpec::optional("path").with_type(ArgumentType::GreedyString)],
        )?;

        ctx.logger().info(PLUGIN_NAME, "enabled");
        Ok(())
    }

    fn on_disable(&mut self, ctx: &mut PluginContext<'_>) -> SdkResult<()> {
        let config = ctx.config();
        let result = self.service.persist(&config);
        ctx.logger().info(PLUGIN_NAME, "disabled");
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_meta_negotiates_api_version() {
        let meta = plugin_meta();
        assert_eq!(meta.name, PLUGIN_NAME);
        assert_eq!(meta.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(meta.api_version, Some(ApiVersion::new(8, 0)));
        assert!(ApiVersion::new(8, 0).is_compatible_with(CURRENT_API_VERSION));
    }

    #[test]
    fn enable_and_disable_round_trip() {
        let data_dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("{err}"),
        };
        let mut host = LiveServerHost::new();
        host.server_mut().set_data_dir(data_dir.path());
        let mut manager = PluginManager::new();
        assert!(
            manager
                .register(Box::new(SunriseModerationPlugin::new()))
                .is_ok()
        );
        assert!(manager.enable_plugin(PLUGIN_NAME, &mut host).is_ok());
        assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Enabled));
        assert!(host.services().contains::<ModerationService>());
        assert!(manager.disable_plugin(PLUGIN_NAME, &mut host).is_ok());
        assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Disabled));
    }
}
