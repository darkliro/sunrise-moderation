# sunrise-moderation

Clean-room LiteBans-compatible moderation plugin for Sunrise SDK 8.2.0.

## Clean-room notice

`sunrise-moderation` is an independent Rust implementation targeting the Sunrise SDK 8.2.0 API. It contains zero upstream Java code and does not copy, translate, link, or depend on any upstream Java plugin or Bukkit/Paper classes. The moderation model is implemented from scratch around SDK `ServiceRegistry`, `PermissionProvider`, `ConfigStore`, and command registration.

## Features

- Permanent and temporary bans (`/ban`, `/tempban`, `/unban`)
- IP bans (`/banip`, `/tempbanip`, `/unbanip`) enforced on join
- Permanent and temporary mutes (`/mute`, `/tempmute`, `/unmute`) enforced on chat
- Warnings and kicks (`/warn`, `/kick`)
- Per-player audit trail (`/history <player>`)
- Duration parser supporting `s`, `m`, `h`, `d`, `w`, composite durations, and `perm`
- SQLite WAL storage (`moderation.db`, `busy_timeout`, schema migrations and `0600` permissions) in a confined plugin data directory; the legacy `ConfigStore` text format remains supported for adapters/tests
- LiteBans SQLite import (`/moderation import <path>` / `/importlitebans <path>`, or `ModerationService::import_litebans`)
- `ModerationService` exported via `ServiceRegistry` for other plugins (`is_banned`, `is_muted`, `is_ip_banned`)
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
