//! Persistence through the SDK `ConfigStore`, the versioned escaped text format, and SQLite WAL.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sunrise_plugin_sdk::config::ConfigStore;
use sunrise_plugin_sdk::error::{SdkError, SdkResult};
use sunrise_plugin_sdk::identity::PlayerId;

use crate::model::{ModerationState, Punishment, PunishmentKind, Target};

pub const STATE_PATH: &str = "state.dat";
pub const DATABASE_FILE: &str = "moderation.db";
pub const SCHEMA_VERSION: i64 = 1;
const HEADER: &str = "sunrise-moderation-state-v1";
const HEX: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiteBansImportStats {
    pub bans: u64,
    pub ip_bans: u64,
    pub mutes: u64,
    pub warnings: u64,
    pub kicks: u64,
}

impl LiteBansImportStats {
    #[must_use]
    pub const fn total(self) -> u64 {
        self.bans + self.mutes + self.warnings + self.kicks
    }
}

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

/// Validate and canonicalize a plugin data directory with no traversing components or symlinks.
pub fn ensure_confined_data_dir(dir: &Path) -> Result<PathBuf, String> {
    if dir.as_os_str().is_empty() {
        return Err("moderation data directory must not be empty".to_owned());
    }
    for component in dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(format!(
                "moderation data directory {} contains a parent traversal",
                dir.display()
            ));
        }
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "moderation data directory {} must not be a symlink",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "moderation data path {} is not a directory",
                    dir.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|error| {
                format!(
                    "unable to create moderation data directory {}: {error}",
                    dir.display()
                )
            })?;
        }
        Err(error) => {
            return Err(format!(
                "unable to inspect moderation data directory {}: {error}",
                dir.display()
            ));
        }
    }
    let canonical = fs::canonicalize(dir).map_err(|error| {
        format!(
            "unable to canonicalize moderation data directory {}: {error}",
            dir.display()
        )
    })?;
    let meta = fs::symlink_metadata(&canonical)
        .map_err(|error| format!("unable to inspect {}: {error}", canonical.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("canonical moderation data directory is not a real directory".to_owned());
    }
    Ok(canonical)
}

fn ensure_database_file_safe(path: &Path) -> Result<(), String> {
    for candidate in [path.to_path_buf(), wal_path(path), shm_path(path)] {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to use symlinked moderation database file {}",
                    candidate.display()
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(format!(
                    "refusing to use directory {} as a database file",
                    candidate.display()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "unable to inspect {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push("-wal");
    PathBuf::from(name)
}

fn shm_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push("-shm");
    PathBuf::from(name)
}

fn configure_connection(conn: &Connection, require_wal: bool) -> Result<(), String> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|error| format!("configure sqlite busy timeout: {error}"))?;
    conn.pragma_update(None, "busy_timeout", 5_000)
        .map_err(|error| format!("configure sqlite busy_timeout pragma: {error}"))?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|error| format!("enable sqlite WAL: {error}"))?;
    if require_wal && !mode.eq_ignore_ascii_case("wal") {
        return Err(format!(
            "sqlite did not switch to WAL (journal_mode = {mode})"
        ));
    }
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(|error| format!("configure sqlite synchronous: {error}"))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| format!("configure sqlite foreign keys: {error}"))?;
    Ok(())
}

const MIGRATIONS: &[(i64, &str)] = &[(
    1,
    "CREATE TABLE IF NOT EXISTS punishments (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,
        target_uuid TEXT,
        target_name TEXT NOT NULL,
        actor TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_by TEXT,
        revoked_reason TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_punishments_name ON punishments(target_name COLLATE NOCASE);
    CREATE INDEX IF NOT EXISTS idx_punishments_uuid ON punishments(target_uuid);
    CREATE INDEX IF NOT EXISTS idx_punishments_kind ON punishments(kind);",
)];

pub fn migrate(conn: &mut Connection) -> Result<(), String> {
    configure_connection(conn, false)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );",
    )
    .map_err(|error| format!("create schema_migrations: {error}"))?;
    let current: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("read schema version: {error}"))?;
    if current > SCHEMA_VERSION {
        return Err(format!(
            "moderation database schema v{current} is newer than supported v{SCHEMA_VERSION}"
        ));
    }
    for &(version, sql) in MIGRATIONS {
        if version <= current {
            continue;
        }
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| format!("start migration v{version}: {error}"))?;
        transaction
            .execute_batch(sql)
            .map_err(|error| format!("apply migration v{version}: {error}"))?;
        transaction
            .execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![version, i64::try_from(now_ms()).unwrap_or(i64::MAX)],
            )
            .map_err(|error| format!("record migration v{version}: {error}"))?;
        transaction
            .commit()
            .map_err(|error| format!("commit migration v{version}: {error}"))?;
    }
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|error| format!("set schema user_version: {error}"))?;
    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn open_connection(path: &Path) -> Result<Connection, String> {
    let require_wal = path != Path::new(":memory:");
    if require_wal {
        ensure_database_file_safe(path)?;
    }
    let mut conn = if require_wal {
        Connection::open(path)
    } else {
        Connection::open_in_memory()
    }
    .map_err(|error| format!("open moderation database {}: {error}", path.display()))?;
    migrate(&mut conn)?;
    if require_wal {
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(|error| format!("read sqlite journal_mode: {error}"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(format!(
                "sqlite did not switch to WAL (journal_mode = {mode})"
            ));
        }
    }
    #[cfg(unix)]
    if require_wal {
        use std::os::unix::fs::PermissionsExt;
        let permissions = fs::Permissions::from_mode(0o600);
        for candidate in [path.to_path_buf(), wal_path(path), shm_path(path)] {
            if candidate.exists()
                && let Err(error) = fs::set_permissions(&candidate, permissions.clone())
            {
                return Err(format!(
                    "unable to restrict permissions on {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(conn)
}

fn load_state_from_conn(conn: &Connection) -> Result<ModerationState, String> {
    let mut statement = conn
        .prepare(
            "SELECT id, kind, target_uuid, target_name, actor, reason, created_at_ms, \
             expires_at_ms, revoked, revoked_by, revoked_reason FROM punishments ORDER BY id",
        )
        .map_err(|error| format!("prepare moderation load: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            let id: i64 = row.get(0)?;
            let kind: String = row.get(1)?;
            let uuid: Option<String> = row.get(2)?;
            let name: String = row.get(3)?;
            let actor: String = row.get(4)?;
            let reason: String = row.get(5)?;
            let created_at_ms: i64 = row.get(6)?;
            let expires_at_ms: Option<i64> = row.get(7)?;
            let revoked: i64 = row.get(8)?;
            let revoked_by: Option<String> = row.get(9)?;
            let revoked_reason: Option<String> = row.get(10)?;
            Ok((
                id,
                kind,
                uuid,
                name,
                actor,
                reason,
                created_at_ms,
                expires_at_ms,
                revoked,
                revoked_by,
                revoked_reason,
            ))
        })
        .map_err(|error| format!("query moderation state: {error}"))?;
    let mut state = ModerationState {
        next_id: 1,
        punishments: Vec::new(),
    };
    for row in rows {
        let (
            id,
            kind,
            uuid,
            name,
            actor,
            reason,
            created_at_ms,
            expires_at_ms,
            revoked,
            revoked_by,
            revoked_reason,
        ) = row.map_err(|error| format!("read moderation row: {error}"))?;
        let kind = PunishmentKind::parse(&kind)
            .ok_or_else(|| format!("unknown punishment kind '{kind}' in database"))?;
        let target_uuid = match uuid.as_deref().map(str::trim) {
            None | Some("") | Some("-") => None,
            Some(raw) => Some(
                PlayerId::parse_str(raw)
                    .map_err(|_| format!("invalid target uuid '{raw}' in database"))?,
            ),
        };
        let id_u64 = u64::try_from(id).map_err(|_| format!("negative punishment id {id}"))?;
        let created = u64::try_from(created_at_ms)
            .map_err(|_| format!("negative created_at_ms for punishment {id}"))?;
        let expires = match expires_at_ms {
            None => None,
            Some(value) => Some(
                u64::try_from(value)
                    .map_err(|_| format!("negative expires_at_ms for punishment {id}"))?,
            ),
        };
        state.punishments.push(Punishment {
            id: id_u64,
            kind,
            target: Target {
                uuid: target_uuid,
                name,
            },
            actor,
            reason,
            created_at_ms: created,
            expires_at_ms: expires,
            revoked: revoked != 0,
            revoked_by,
            revoked_reason,
        });
        if id_u64 >= state.next_id {
            state.next_id = id_u64.saturating_add(1);
        }
    }
    if state.next_id == 0 {
        state.next_id = 1;
    }
    Ok(state)
}

fn save_state_to_conn(conn: &mut Connection, state: &ModerationState) -> Result<(), String> {
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("start moderation save transaction: {error}"))?;
    transaction
        .execute("DELETE FROM punishments", [])
        .map_err(|error| format!("clear moderation punishments: {error}"))?;
    {
        let mut insert = transaction
            .prepare(
                "INSERT INTO punishments (id, kind, target_uuid, target_name, actor, reason, \
                 created_at_ms, expires_at_ms, revoked, revoked_by, revoked_reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .map_err(|error| format!("prepare moderation insert: {error}"))?;
        for punishment in &state.punishments {
            let id = i64::try_from(punishment.id)
                .map_err(|_| format!("punishment id {} is out of range", punishment.id))?;
            let created = i64::try_from(punishment.created_at_ms).map_err(|_| {
                format!("created_at_ms {} is out of range", punishment.created_at_ms)
            })?;
            let expires = match punishment.expires_at_ms {
                None => None,
                Some(value) => Some(
                    i64::try_from(value)
                        .map_err(|_| format!("expires_at_ms {value} is out of range"))?,
                ),
            };
            insert
                .execute(params![
                    id,
                    punishment.kind.as_str(),
                    punishment.target.uuid.map(|uuid| uuid.to_string()),
                    punishment.target.name,
                    punishment.actor,
                    punishment.reason,
                    created,
                    expires,
                    i64::from(punishment.revoked),
                    punishment.revoked_by,
                    punishment.revoked_reason,
                ])
                .map_err(|error| format!("insert moderation punishment: {error}"))?;
        }
    }
    transaction
        .commit()
        .map_err(|error| format!("commit moderation save: {error}"))
}

pub fn initialize_db(path: &Path) -> Result<(), String> {
    let _conn = open_connection(path)?;
    Ok(())
}

pub fn load_state_from_db(path: &Path) -> Result<ModerationState, String> {
    let conn = open_connection(path)?;
    load_state_from_conn(&conn)
}

pub fn save_state_to_db(path: &Path, state: &ModerationState) -> Result<(), String> {
    let mut conn = open_connection(path)?;
    save_state_to_conn(&mut conn, state)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|error| format!("inspect source database tables: {error}"))
}

fn value_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Integer(number) => Some(number.to_string()),
        Value::Real(number) => Some(number.to_string()),
        Value::Text(text) => Some(text.clone()),
        Value::Blob(bytes) => String::from_utf8(bytes.to_vec()).ok(),
    }
}

fn value_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        Value::Real(number) => Some(*number as i64),
        Value::Text(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn find_col(columns: &[String], names: &[&str]) -> Option<usize> {
    for name in names {
        if let Some(index) = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(name))
        {
            return Some(index);
        }
    }
    None
}

fn read_col(row: &rusqlite::Row<'_>, index: Option<usize>) -> Option<Value> {
    let index = index?;
    row.get::<_, Value>(index).ok()
}

fn normalize_timestamp(raw: i64) -> u64 {
    if raw <= 0 {
        0
    } else {
        let value = raw as u64;
        if value < 100_000_000_000 {
            value.saturating_mul(1_000)
        } else {
            value
        }
    }
}

fn normalize_expiry(raw: i64) -> Option<u64> {
    if raw <= 0 || raw >= 9_999_999_999_999 {
        None
    } else {
        Some(normalize_timestamp(raw))
    }
}

fn import_table(
    source: &Connection,
    table: &str,
    table_kind: PunishmentKind,
    state: &mut ModerationState,
    stats: &mut LiteBansImportStats,
) -> Result<(), String> {
    if !table_exists(source, table)? {
        return Ok(());
    }
    let sql = format!("SELECT * FROM \"{table}\"");
    let mut statement = source
        .prepare(&sql)
        .map_err(|error| format!("prepare LiteBans table {table}: {error}"))?;
    let columns: Vec<String> = statement.column_names().map(str::to_owned).collect();
    let uuid_col = find_col(&columns, &["uuid", "player_uuid", "uuid_player"]);
    let ip_col = find_col(&columns, &["ip", "ip_address"]);
    let name_col = find_col(
        &columns,
        &["name", "player", "player_name", "username", "target_name"],
    );
    let reason_col = find_col(&columns, &["reason"]);
    let actor_col = find_col(
        &columns,
        &[
            "banned_by_name",
            "muted_by_name",
            "warned_by_name",
            "kicked_by_name",
            "admin_name",
            "actor",
            "banned_by",
            "admin",
            "operator",
            "staff",
        ],
    );
    let time_col = find_col(&columns, &["time", "created_at", "created_at_ms", "date"]);
    let until_col = find_col(
        &columns,
        &["until", "expires_at", "expires", "expires_at_ms"],
    );
    let active_col = find_col(&columns, &["active", "valid", "enabled"]);
    let rows = statement
        .query_map([], |row| {
            let uuid = read_col(row, uuid_col)
                .as_ref()
                .and_then(value_string)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && value != "-");
            let ip = read_col(row, ip_col)
                .as_ref()
                .and_then(value_string)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && value != "-");
            let name = read_col(row, name_col)
                .as_ref()
                .and_then(value_string)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let reason = read_col(row, reason_col)
                .as_ref()
                .and_then(value_string)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let actor = read_col(row, actor_col)
                .as_ref()
                .and_then(value_string)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let time = read_col(row, time_col).as_ref().and_then(value_i64);
            let until = read_col(row, until_col).as_ref().and_then(value_i64);
            let active = match read_col(row, active_col) {
                Some(Value::Integer(value)) => Some(value != 0),
                Some(Value::Real(value)) => Some(value != 0.0),
                Some(Value::Text(text)) => {
                    let lower = text.trim().to_ascii_lowercase();
                    Some(!(lower == "0" || lower == "false" || lower == "no"))
                }
                _ => None,
            };
            Ok((uuid, ip, name, reason, actor, time, until, active))
        })
        .map_err(|error| format!("query LiteBans table {table}: {error}"))?;
    for row in rows {
        let (uuid, ip, name, reason, actor, time, until, active) =
            row.map_err(|error| format!("read LiteBans row from {table}: {error}"))?;
        let parsed_uuid = uuid
            .as_deref()
            .and_then(|raw| PlayerId::parse_str(raw).ok());
        if parsed_uuid.is_none() && uuid.is_some() {
            continue;
        }
        let mut kind = table_kind;
        let target_name = match (name, uuid.as_deref(), ip.as_deref()) {
            (Some(name), _, _) => name,
            (None, Some(uuid), _) => uuid.to_owned(),
            (None, None, Some(ip)) => {
                if kind == PunishmentKind::Ban {
                    kind = PunishmentKind::IpBan;
                }
                ip.to_owned()
            }
            (None, None, None) => continue,
        };
        if kind == PunishmentKind::IpBan && target_name.is_empty() {
            continue;
        }
        let created_at_ms = normalize_timestamp(time.unwrap_or(0));
        let expires_at_ms = until.and_then(normalize_expiry);
        let actor = actor.unwrap_or_else(|| "LiteBans import".to_owned());
        let reason = reason.unwrap_or_else(|| "No reason given".to_owned());
        let target = Target {
            uuid: parsed_uuid,
            name: target_name,
        };
        let duplicate = state.punishments.iter().any(|entry| {
            entry.kind == kind
                && entry.created_at_ms == created_at_ms
                && entry.target.matches(&target)
                && entry.reason == reason
        });
        if duplicate {
            continue;
        }
        let revoked = active == Some(false);
        let record = state.record(kind, target, actor, reason, created_at_ms, expires_at_ms);
        if revoked
            && let Some(entry) = state
                .punishments
                .iter_mut()
                .find(|entry| entry.id == record.id)
        {
            entry.revoked = true;
            entry.revoked_by = Some("LiteBans import".to_owned());
            entry.revoked_reason = Some("marked inactive in LiteBans".to_owned());
        }
        match kind {
            PunishmentKind::Ban => stats.bans += 1,
            PunishmentKind::IpBan => {
                stats.bans += 1;
                stats.ip_bans += 1;
            }
            PunishmentKind::Mute => stats.mutes += 1,
            PunishmentKind::Warn => stats.warnings += 1,
            PunishmentKind::Kick => stats.kicks += 1,
        }
    }
    Ok(())
}

/// Merge LiteBans SQLite tables (`litebans_bans`, `litebans_mutes`,
/// `litebans_warnings`, `litebans_kicks`) into the destination moderation database.
pub fn import_litebans_db(
    source_path: &Path,
    destination_path: &Path,
) -> Result<LiteBansImportStats, String> {
    if source_path == destination_path {
        return Err("LiteBans import source and destination must be different files".to_owned());
    }
    match fs::symlink_metadata(source_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to import from symlink {}",
                source_path.display()
            ));
        }
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(format!(
                "LiteBans source {} is not a file",
                source_path.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "unable to read LiteBans source {}: {error}",
                source_path.display()
            ));
        }
    }
    let source = Connection::open_with_flags(
        source_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| format!("open LiteBans source {}: {error}", source_path.display()))?;
    source
        .busy_timeout(Duration::from_secs(5))
        .map_err(|error| format!("configure LiteBans source: {error}"))?;
    let mut destination = open_connection(destination_path)?;
    let mut state = load_state_from_conn(&destination)?;
    let mut stats = LiteBansImportStats::default();
    let primary_tables = [
        ("litebans_bans", PunishmentKind::Ban),
        ("litebans_mutes", PunishmentKind::Mute),
        ("litebans_warnings", PunishmentKind::Warn),
        ("litebans_kicks", PunishmentKind::Kick),
    ];
    let mut found_any = false;
    for (table, kind) in primary_tables {
        if table_exists(&source, table)? {
            found_any = true;
            import_table(&source, table, kind, &mut state, &mut stats)?;
        }
    }
    if !found_any {
        let fallback_tables = [
            ("bans", PunishmentKind::Ban),
            ("mutes", PunishmentKind::Mute),
            ("warnings", PunishmentKind::Warn),
            ("kicks", PunishmentKind::Kick),
        ];
        for (table, kind) in fallback_tables {
            if table_exists(&source, table)? {
                found_any = true;
                import_table(&source, table, kind, &mut state, &mut stats)?;
            }
        }
    }
    if !found_any {
        return Err(format!(
            "no LiteBans tables found in {}",
            source_path.display()
        ));
    }
    save_state_to_conn(&mut destination, &state)?;
    Ok(stats)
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

    #[test]
    fn sqlite_roundtrip_wal_and_migrations_are_idempotent() {
        let dir = tempfile::tempdir().unwrap_or_else(|err| panic!("{err}"));
        let path = dir.path().join(DATABASE_FILE);
        assert!(initialize_db(&path).is_ok());
        let state = sample_state();
        assert!(save_state_to_db(&path, &state).is_ok());
        assert!(initialize_db(&path).is_ok());
        let loaded = match load_state_from_db(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(loaded, state);
        let conn = match Connection::open(&path) {
            Ok(conn) => conn,
            Err(err) => panic!("{err}"),
        };
        let mode: String = match conn.query_row("PRAGMA journal_mode", [], |row| row.get(0)) {
            Ok(mode) => mode,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let version: i64 =
            match conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            }) {
                Ok(version) => version,
                Err(err) => panic!("{err}"),
            };
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn litebans_import_reads_bans_and_mutes() {
        let dir = tempfile::tempdir().unwrap_or_else(|err| panic!("{err}"));
        let source_path = dir.path().join("litebans.db");
        let dest_path = dir.path().join("moderation.db");
        let source = match Connection::open(&source_path) {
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
            (1, '11111111-1111-1111-1111-111111111111', NULL, 'griefing', 'Admin', 1000000, 0, 1),
            (2, NULL, '10.0.0.5', 'proxy abuse', 'Admin', 1000001, 0, 1);
        INSERT INTO litebans_mutes VALUES
            (1, '11111111-1111-1111-1111-111111111111', 'spam', 'Mod', 1000002, 0);";
        assert!(source.execute_batch(setup).is_ok());
        drop(source);
        let stats = match import_litebans_db(&source_path, &dest_path) {
            Ok(stats) => stats,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(stats.bans, 2);
        assert_eq!(stats.ip_bans, 1);
        assert_eq!(stats.mutes, 1);
        let state = match load_state_from_db(&dest_path) {
            Ok(state) => state,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(state.punishments.len(), 3);
        assert!(
            state
                .punishments
                .iter()
                .any(|entry| entry.kind == PunishmentKind::IpBan)
        );
    }
}
