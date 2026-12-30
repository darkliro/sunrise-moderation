//! Command parsing and execution for moderation commands.

use std::path::Path;

use crate::engine::ModerationService;
use crate::model::{Punishment, PunishmentKind, Target, format_duration, parse_duration};
use crate::storage::LiteBansImportStats;

pub const DEFAULT_REASON: &str = "No reason given";

/// Host operations the command layer needs without depending on a concrete server.
pub trait CommandHost {
    fn resolve_target(&mut self, query: &str) -> Target;
    fn kick_online(&mut self, target: &Target, message: &str) -> bool;
    fn kick_ip(&mut self, _ip: &str, _message: &str) -> usize {
        0
    }
    fn broadcast(&mut self, message: &str);
    fn persist(&mut self, service: &ModerationService) -> Result<(), String>;
    fn import_litebans(
        &mut self,
        service: &ModerationService,
        source: &Path,
    ) -> Result<LiteBansImportStats, String> {
        let _ = service;
        let _ = source;
        Err("LiteBans import is not supported by this host".to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub messages: Vec<String>,
    pub ok: bool,
    pub changed: bool,
}

impl CommandOutput {
    fn result(messages: Vec<String>, changed: bool) -> Self {
        Self {
            messages,
            ok: true,
            changed,
        }
    }

    fn error(message: impl Into<String>) -> Self {
        Self {
            messages: vec![message.into()],
            ok: false,
            changed: false,
        }
    }
}

type Outcome = Result<(Vec<String>, bool), String>;

pub fn dispatch(
    command: &str,
    args: &[String],
    actor: &str,
    service: &ModerationService,
    host: &mut dyn CommandHost,
    now_ms: u64,
) -> CommandOutput {
    let command = command.trim().trim_start_matches('/').to_ascii_lowercase();
    let outcome = match command.as_str() {
        "ban" => cmd_restriction(
            PunishmentKind::Ban,
            false,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "tempban" => cmd_restriction(
            PunishmentKind::Ban,
            true,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "unban" => cmd_revoke(PunishmentKind::Ban, service, args, actor, host, now_ms),
        "banip" => cmd_restriction(
            PunishmentKind::IpBan,
            false,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "tempbanip" => cmd_restriction(
            PunishmentKind::IpBan,
            true,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "unbanip" => cmd_revoke(PunishmentKind::IpBan, service, args, actor, host, now_ms),
        "mute" => cmd_restriction(
            PunishmentKind::Mute,
            false,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "tempmute" => cmd_restriction(
            PunishmentKind::Mute,
            true,
            service,
            args,
            actor,
            host,
            now_ms,
        ),
        "unmute" => cmd_revoke(PunishmentKind::Mute, service, args, actor, host, now_ms),
        "warn" => cmd_warn(service, args, actor, host, now_ms),
        "kick" => cmd_kick(service, args, actor, host, now_ms),
        "history" => cmd_history(service, args, now_ms),
        "moderation" => cmd_moderation(service, args, host),
        "importlitebans" => cmd_import_litebans(service, args, host),
        other => Err(format!("Unknown moderation command '{other}'.")),
    };
    finish(service, host, outcome)
}

fn finish(
    service: &ModerationService,
    host: &mut dyn CommandHost,
    outcome: Outcome,
) -> CommandOutput {
    match outcome {
        Ok((messages, changed)) => {
            if changed && let Err(err) = host.persist(service) {
                return CommandOutput::error(format!("Failed to save moderation state: {err}"));
            }
            CommandOutput::result(messages, changed)
        }
        Err(message) => CommandOutput::error(message),
    }
}

fn join_reason(args: &[String]) -> String {
    let joined = args.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        DEFAULT_REASON.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn past_tense(kind: PunishmentKind) -> &'static str {
    match kind {
        PunishmentKind::Ban | PunishmentKind::IpBan => "Banned",
        PunishmentKind::Mute => "Muted",
        PunishmentKind::Warn => "Warned",
        PunishmentKind::Kick => "Kicked",
    }
}

fn restriction_usage(kind: PunishmentKind, temporary: bool) -> String {
    match kind {
        PunishmentKind::Ban if temporary => {
            "Usage: /tempban <player> <duration> [reason]".to_owned()
        }
        PunishmentKind::Ban => "Usage: /ban <player> [reason]".to_owned(),
        PunishmentKind::IpBan if temporary => {
            "Usage: /tempbanip <ip> <duration> [reason]".to_owned()
        }
        PunishmentKind::IpBan => "Usage: /banip <ip> [reason]".to_owned(),
        PunishmentKind::Mute if temporary => {
            "Usage: /tempmute <player> <duration> [reason]".to_owned()
        }
        PunishmentKind::Mute => "Usage: /mute <player> [reason]".to_owned(),
        PunishmentKind::Warn | PunishmentKind::Kick => "Usage: /warn <player> [reason]".to_owned(),
    }
}

fn cmd_restriction(
    kind: PunishmentKind,
    temporary: bool,
    service: &ModerationService,
    args: &[String],
    actor: &str,
    host: &mut dyn CommandHost,
    now_ms: u64,
) -> Outcome {
    let usage = restriction_usage(kind, temporary);
    let Some(raw_target) = args.first() else {
        return Err(usage);
    };
    let query = raw_target.trim();
    if query.is_empty() {
        return Err(usage);
    }
    let (duration_ms, reason_start) = if temporary {
        let Some(raw_duration) = args.get(1) else {
            return Err(usage);
        };
        (parse_duration(raw_duration)?, 2)
    } else {
        (None, 1)
    };
    let reason = join_reason(args.get(reason_start..).unwrap_or(&[]));
    let target = if kind == PunishmentKind::IpBan {
        Target::new(query)
    } else {
        host.resolve_target(query)
    };
    let _punishment = service.punish(kind, target.clone(), actor, &reason, now_ms, duration_ms)?;
    let verb = past_tense(kind);
    let message = match (temporary, duration_ms) {
        (true, Some(ms)) => format!(
            "{verb} {} for {} by {actor}: {reason}",
            target.name,
            format_duration(ms)
        ),
        _ => format!("{verb} {} by {actor}: {reason}", target.name),
    };
    match kind {
        PunishmentKind::Ban => {
            let kick_message = format!("Banned: {reason}");
            let _kicked = host.kick_online(&target, &kick_message);
        }
        PunishmentKind::IpBan => {
            let kick_message = format!("IP banned: {reason}");
            let _kicked = host.kick_ip(&target.name, &kick_message);
        }
        _ => {}
    }
    host.broadcast(&message);
    Ok((vec![message], true))
}

fn cmd_revoke(
    kind: PunishmentKind,
    service: &ModerationService,
    args: &[String],
    actor: &str,
    host: &mut dyn CommandHost,
    now_ms: u64,
) -> Outcome {
    let usage = match kind {
        PunishmentKind::Ban => "Usage: /unban <player> [reason]",
        PunishmentKind::IpBan => "Usage: /unbanip <ip> [reason]",
        _ => "Usage: /unmute <player> [reason]",
    };
    let Some(raw_target) = args.first() else {
        return Err(usage.to_owned());
    };
    let query = raw_target.trim();
    if query.is_empty() {
        return Err(usage.to_owned());
    }
    let reason = join_reason(args.get(1..).unwrap_or(&[]));
    let count = service.revoke(kind, query, actor, &reason, now_ms)?;
    let verb = match kind {
        PunishmentKind::Ban | PunishmentKind::IpBan => "Unbanned",
        _ => "Unmuted",
    };
    let message = if count > 1 {
        format!("{verb} {query} ({count} entries) by {actor}: {reason}")
    } else {
        format!("{verb} {query} by {actor}: {reason}")
    };
    host.broadcast(&message);
    Ok((vec![message], true))
}

fn cmd_warn(
    service: &ModerationService,
    args: &[String],
    actor: &str,
    host: &mut dyn CommandHost,
    now_ms: u64,
) -> Outcome {
    let Some(raw_target) = args.first() else {
        return Err("Usage: /warn <player> [reason]".to_owned());
    };
    let query = raw_target.trim();
    if query.is_empty() {
        return Err("Usage: /warn <player> [reason]".to_owned());
    }
    let reason = join_reason(args.get(1..).unwrap_or(&[]));
    let target = host.resolve_target(query);
    let _punishment = service.warn(target.clone(), actor, &reason, now_ms)?;
    let message = format!("Warned {} by {actor}: {reason}", target.name);
    host.broadcast(&message);
    Ok((vec![message], true))
}

fn cmd_kick(
    service: &ModerationService,
    args: &[String],
    actor: &str,
    host: &mut dyn CommandHost,
    now_ms: u64,
) -> Outcome {
    let Some(raw_target) = args.first() else {
        return Err("Usage: /kick <player> [reason]".to_owned());
    };
    let query = raw_target.trim();
    if query.is_empty() {
        return Err("Usage: /kick <player> [reason]".to_owned());
    }
    let reason = join_reason(args.get(1..).unwrap_or(&[]));
    let target = host.resolve_target(query);
    let kick_message = format!("Kicked: {reason}");
    if !host.kick_online(&target, &kick_message) {
        return Err(format!("Player '{}' is not online.", target.name));
    }
    let _punishment = service.record_kick(target.clone(), actor, &reason, now_ms)?;
    let message = format!("Kicked {} by {actor}: {reason}", target.name);
    host.broadcast(&message);
    Ok((vec![message], true))
}

fn cmd_history(service: &ModerationService, args: &[String], now_ms: u64) -> Outcome {
    let Some(raw_target) = args.first() else {
        return Err("Usage: /history <player>".to_owned());
    };
    let query = raw_target.trim();
    if query.is_empty() {
        return Err("Usage: /history <player>".to_owned());
    }
    let entries = service.history(query);
    if entries.is_empty() {
        return Ok((vec![format!("No moderation history for '{query}'.")], false));
    }
    let mut messages = Vec::with_capacity(entries.len() + 1);
    messages.push(format!(
        "Moderation history for '{query}' ({} entries):",
        entries.len()
    ));
    for entry in &entries {
        messages.push(format_history_entry(entry, now_ms));
    }
    Ok((messages, false))
}

fn cmd_moderation(
    service: &ModerationService,
    args: &[String],
    host: &mut dyn CommandHost,
) -> Outcome {
    let Some(action) = args.first() else {
        return Err("Usage: /moderation import <path>".to_owned());
    };
    match action.to_ascii_lowercase().as_str() {
        "import" => {
            if args.len() < 2 {
                return Err("Usage: /moderation import <path>".to_owned());
            }
            let path = args[1..].join(" ");
            import_and_report(service, &path, host)
        }
        other => Err(format!("Unknown moderation admin action '{other}'.")),
    }
}

fn cmd_import_litebans(
    service: &ModerationService,
    args: &[String],
    host: &mut dyn CommandHost,
) -> Outcome {
    if args.is_empty() {
        return Err("Usage: /importlitebans <path>".to_owned());
    }
    let path = args.join(" ");
    import_and_report(service, &path, host)
}

fn import_and_report(
    service: &ModerationService,
    path: &str,
    host: &mut dyn CommandHost,
) -> Outcome {
    let stats = host.import_litebans(service, Path::new(path))?;
    let message = format!(
        "Imported LiteBans data: {} bans ({} IP), {} mutes, {} warnings, {} kicks.",
        stats.bans, stats.ip_bans, stats.mutes, stats.warnings, stats.kicks
    );
    host.broadcast(&message);
    Ok((vec![message], false))
}

fn format_history_entry(punishment: &Punishment, now_ms: u64) -> String {
    let target = punishment.target.uuid.map_or_else(
        || punishment.target.name.clone(),
        |id| format!("{} ({id})", punishment.target.name),
    );
    let status = if punishment.revoked {
        format!(
            "revoked by {}: {}",
            punishment.revoked_by.as_deref().unwrap_or("unknown"),
            punishment
                .revoked_reason
                .as_deref()
                .unwrap_or("No reason given")
        )
    } else if let Some(expires_at_ms) = punishment.expires_at_ms {
        if expires_at_ms <= now_ms {
            format!("expired at {expires_at_ms}")
        } else {
            format!("active until {expires_at_ms}")
        }
    } else if punishment.kind.is_restriction() {
        "active permanent".to_owned()
    } else {
        "recorded".to_owned()
    };
    format!(
        "#{} {} target={} actor={} created_at_ms={} status={} reason={}",
        punishment.id,
        punishment.kind.as_str(),
        target,
        punishment.actor,
        punishment.created_at_ms,
        status,
        punishment.reason
    )
}
