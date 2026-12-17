# sunrise-moderation

Clean-room LiteBans-compatible moderation plugin for Sunrise SDK 8.1.2.

## Clean-room notice

`sunrise-moderation` is an independent Rust implementation targeting the Sunrise SDK 8.1.2 API. It contains zero upstream Java code and does not copy, translate, link, or depend on any upstream Java plugin or Bukkit/Paper classes. The moderation model is implemented from scratch around SDK `ServiceRegistry`, `PermissionProvider`, `ConfigStore`, and command registration.

## Features

- Permanent and temporary bans (`/ban`, `/tempban`, `/unban`)
- Permanent and temporary mutes (`/mute`, `/tempmute`, `/unmute`)
- Warnings and kicks (`/warn`, `/kick`)
- Per-player audit trail (`/history <player>`)
- Duration parser supporting `s`, `m`, `h`, `d`, `w`, composite durations, and `perm`
- Thread-safe in-memory state persisted through the SDK `ConfigStore`
- `ModerationService` exported via `ServiceRegistry` for other plugins (`is_banned`, `is_muted`)
- Permission nodes `sunrise.mod.{ban,mute,warn,kick,history,admin}`

## License

PolyForm Shield License 1.0.0. See [LICENSE](LICENSE).

## Quick start

```sh
cargo test
sunrise-plugin check .
sunrise-plugin sim . --scenario sim.toml
sunrise-plugin bench . --ticks 5 --events-per-tick 4
```
