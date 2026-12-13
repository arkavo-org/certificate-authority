//! Operational index of accepted issuances. Refusals are not stored.

use std::path::{Path, PathBuf};

use arkavo_ca_api::{Identifier, IssuanceState, Profile};
use rusqlite::{Connection, OptionalExtension};

use crate::policy::{IssuanceRecord, IssueError, LandmarkState};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS issuances (
    issuance_id TEXT PRIMARY KEY,
    client_kid TEXT NOT NULL,
    request_id TEXT NOT NULL,
    body_sha256 BLOB NOT NULL,
    profile TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('logged', 'issued')),
    serial TEXT NOT NULL,
    log_number INTEGER NOT NULL,
    log_index INTEGER NOT NULL,
    csr_der BLOB NOT NULL,
    identifiers_json TEXT NOT NULL,
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    certificate_pem TEXT,
    created_at INTEGER NOT NULL,
    entry_sha256 BLOB,
    landmark_certificate_pem TEXT,
    landmark_state TEXT NOT NULL DEFAULT 'pending' CHECK (landmark_state IN ('pending', 'issued', 'expired')),
    UNIQUE (client_kid, request_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS issuance_position ON issuances(log_number, log_index);
CREATE INDEX IF NOT EXISTS issuance_state_index ON issuances(state, log_index);
CREATE TABLE IF NOT EXISTS append_intent (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    issuance_id TEXT NOT NULL REFERENCES issuances(issuance_id),
    entry BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS mirror_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cosigned_size INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS replay_guard (
    kid TEXT NOT NULL,
    jti TEXT NOT NULL,
    retain_until INTEGER NOT NULL,
    PRIMARY KEY (kid, jti)
);
CREATE INDEX IF NOT EXISTS replay_guard_retain_until ON replay_guard(retain_until);";

const COMMITTED_VIEW: &str = "
DROP VIEW IF EXISTS committed_issuances;
CREATE VIEW committed_issuances AS
    SELECT * FROM issuances WHERE issuance_id NOT IN (SELECT issuance_id FROM append_intent);
CREATE INDEX IF NOT EXISTS issuance_landmark_state_index ON issuances(landmark_state, log_index);";

pub(crate) struct Store {
    path: PathBuf,
    conn: Connection,
}

pub(crate) struct NewIssuance<'a> {
    pub issuance_id: &'a str,
    pub client_kid: &'a str,
    pub request_id: &'a str,
    pub body_sha256: &'a [u8],
    pub profile: &'a str,
    pub serial: &'a str,
    pub log_number: i64,
    pub log_index: i64,
    pub csr_der: &'a [u8],
    pub identifiers_json: &'a str,
    pub not_before: i64,
    pub not_after: i64,
    pub created_at: i64,
    pub entry_sha256: &'a [u8],
}

struct RawRow {
    issuance_id: String,
    client_kid: String,
    request_id: String,
    body_sha256: Vec<u8>,
    profile: String,
    state: String,
    serial: String,
    log_number: i64,
    log_index: i64,
    csr_der: Vec<u8>,
    identifiers_json: String,
    not_before: i64,
    not_after: i64,
    certificate_pem: Option<String>,
    created_at: i64,
    entry_sha256: Option<Vec<u8>>,
    landmark_certificate_pem: Option<String>,
    landmark_state: String,
}

impl Store {
    pub(crate) fn open(path: &Path) -> Result<Self, IssueError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        precreate_private(path)?;
        // Pre-create SQLite WAL sidecar files with mode 0600 before enabling
        // WAL mode so they are never transiently created with a wider umask.
        for suffix in ["-wal", "-shm"] {
            precreate_private(&sidecar_path(path, suffix))?;
        }
        let conn = Connection::open(path)?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(IssueError::Encoding);
        }
        conn.execute("PRAGMA synchronous = FULL", [])?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute("PRAGMA foreign_keys = ON", [])?;
        conn.execute_batch(SCHEMA)?;
        ensure_schema_columns(&conn)?;
        conn.execute_batch(COMMITTED_VIEW)?;
        let store = Self {
            path: path.to_path_buf(),
            conn,
        };
        store.restrict()?;
        Ok(store)
    }

    pub(crate) fn by_request(
        &self,
        client_kid: &str,
        request_id: &str,
    ) -> Result<Option<IssuanceRecord>, IssueError> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM committed_issuances WHERE client_kid = ?1 AND request_id = ?2"),
                [client_kid, request_id],
                read_raw,
            )
            .optional()?;
        raw.map(record).transpose()
    }

    pub(crate) fn by_id(&self, issuance_id: &str) -> Result<Option<IssuanceRecord>, IssueError> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM committed_issuances WHERE issuance_id = ?1"),
                [issuance_id],
                read_raw,
            )
            .optional()?;
        raw.map(record).transpose()
    }

    pub(crate) fn reserve(
        &mut self,
        row: &NewIssuance<'_>,
        entry: &[u8],
    ) -> Result<(), IssueError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO issuances (
                issuance_id, client_kid, request_id, body_sha256, profile, state,
                serial, log_number, log_index, csr_der, identifiers_json,
                not_before, not_after, certificate_pem, created_at, entry_sha256
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, 'logged',
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, NULL, ?13, ?14
            )",
            rusqlite::params![
                row.issuance_id,
                row.client_kid,
                row.request_id,
                row.body_sha256,
                row.profile,
                row.serial,
                row.log_number,
                row.log_index,
                row.csr_der,
                row.identifiers_json,
                row.not_before,
                row.not_after,
                row.created_at,
                row.entry_sha256,
            ],
        )?;
        tx.execute(
            "INSERT INTO append_intent VALUES (1, ?1, ?2)",
            (row.issuance_id, entry),
        )?;
        tx.commit()?;
        self.restrict()?;
        Ok(())
    }

    pub(crate) fn pending_append(&self) -> Result<Option<(u64, Vec<u8>)>, IssueError> {
        let row = self.conn.query_row(
            "SELECT i.log_index, a.entry FROM append_intent a JOIN issuances i USING (issuance_id)",
            [], |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)),
        ).optional()?;
        row.map(|(index, entry)| {
            Ok((
                u64::try_from(index).map_err(|_| IssueError::Encoding)?,
                entry,
            ))
        })
        .transpose()
    }

    pub(crate) fn finish_append(&self) -> Result<(), IssueError> {
        self.conn
            .execute("DELETE FROM append_intent WHERE singleton = 1", [])?;
        Ok(())
    }

    pub(crate) fn check_rows(
        &self,
        mut check: impl FnMut(IssuanceRecord) -> Result<(), IssueError>,
    ) -> Result<(), IssueError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM issuances ORDER BY log_index"
        ))?;
        for row in stmt.query_map([], read_raw)? {
            check(record(row?)?)?;
        }
        Ok(())
    }

    pub(crate) fn list_logged(&self) -> Result<Vec<IssuanceRecord>, IssueError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM committed_issuances WHERE state = 'logged' ORDER BY log_index"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], read_raw)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(record(row?)?);
        }
        Ok(out)
    }

    /// Sets `state` to `issued` and stores the PEM. The row must still be `logged`.
    pub(crate) fn mark_issued(
        &self,
        issuance_id: &str,
        certificate_pem: &str,
    ) -> Result<(), IssueError> {
        if certificate_pem.is_empty() {
            return Err(IssueError::Encoding);
        }
        let updated = self.conn.execute(
            "UPDATE issuances SET state = 'issued', certificate_pem = ?1
             WHERE issuance_id = ?2 AND state = 'logged' AND issuance_id NOT IN (SELECT issuance_id FROM append_intent)",
            rusqlite::params![certificate_pem, issuance_id],
        )?;
        if updated != 1 {
            return Err(IssueError::Encoding);
        }
        self.restrict()?;
        Ok(())
    }

    pub(crate) fn mirror_cosigned_size(&self) -> Result<u64, IssueError> {
        let size: Option<i64> = self
            .conn
            .query_row(
                "SELECT cosigned_size FROM mirror_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match size {
            Some(value) => u64::try_from(value).map_err(|_| IssueError::Encoding),
            None => Ok(0),
        }
    }

    pub(crate) fn record_mirror_cosigned_size(&self, size: u64) -> Result<(), IssueError> {
        let size_i64 = i64::try_from(size).map_err(|_| IssueError::Encoding)?;
        self.conn.execute(
            "INSERT INTO mirror_state (singleton, cosigned_size) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET cosigned_size = MAX(cosigned_size, excluded.cosigned_size)",
            [size_i64],
        )?;
        self.restrict()?;
        Ok(())
    }

    pub(crate) fn max_not_after_before(&self, tree_size: u64) -> Result<u64, IssueError> {
        let limit = i64::try_from(tree_size).map_err(|_| IssueError::Encoding)?;
        let value: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(not_after), 0) FROM committed_issuances WHERE log_index < ?1",
            [limit],
            |row| row.get(0),
        )?;
        u64::try_from(value).map_err(|_| IssueError::Encoding)
    }

    pub(crate) fn list_pending_landmarks_before(
        &self,
        tree_size: u64,
        now: u64,
    ) -> Result<Vec<IssuanceRecord>, IssueError> {
        let limit = i64::try_from(tree_size).map_err(|_| IssueError::Encoding)?;
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        let sql = format!(
            "SELECT {COLUMNS} FROM committed_issuances
             WHERE state = 'issued'
               AND landmark_state = 'pending'
               AND landmark_certificate_pem IS NULL
               AND log_index < ?1
               AND not_after >= ?2
             ORDER BY log_index"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([limit, now_i64], read_raw)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(record(row?)?);
        }
        Ok(out)
    }

    pub(crate) fn list_pending_landmarks(&self) -> Result<Vec<IssuanceRecord>, IssueError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM committed_issuances
             WHERE landmark_state = 'pending'
             ORDER BY log_index"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], read_raw)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(record(row?)?);
        }
        Ok(out)
    }

    pub(crate) fn mark_landmark_issued(
        &self,
        issuance_id: &str,
        landmark_certificate_pem: &str,
    ) -> Result<(), IssueError> {
        if landmark_certificate_pem.is_empty() {
            return Err(IssueError::Encoding);
        }
        let updated = self.conn.execute(
            "UPDATE issuances
             SET landmark_certificate_pem = ?1, landmark_state = 'issued'
             WHERE issuance_id = ?2
               AND state = 'issued'
               AND landmark_state = 'pending'
               AND issuance_id NOT IN (SELECT issuance_id FROM append_intent)",
            rusqlite::params![landmark_certificate_pem, issuance_id],
        )?;
        if updated != 1 {
            return Err(IssueError::Encoding);
        }
        self.restrict()?;
        Ok(())
    }

    pub(crate) fn expire_unlandmarked(&self, now: u64) -> Result<usize, IssueError> {
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        let updated = self.conn.execute(
            "UPDATE issuances
             SET landmark_state = 'expired'
             WHERE landmark_state = 'pending'
               AND landmark_certificate_pem IS NULL
               AND not_after < ?1",
            [now_i64],
        )?;
        if updated > 0 {
            self.restrict()?;
        }
        Ok(updated)
    }

    pub(crate) fn oldest_logged_created_at(&self) -> Result<Option<u64>, IssueError> {
        let value: Option<i64> = self.conn.query_row(
            "SELECT MIN(created_at) FROM committed_issuances WHERE state = 'logged'",
            [],
            |row| row.get(0),
        )?;
        value
            .map(|ts| u64::try_from(ts).map_err(|_| IssueError::Encoding))
            .transpose()
    }

    /// Atomically inserts all recovered historical issuance rows and advances
    /// `mirror_state.cosigned_size` in a single SQLite transaction so a failure
    /// never leaves half-committed recovery state.
    pub(crate) fn insert_recovered_batch(
        &mut self,
        rows: &[NewIssuance<'_>],
        cosigned_size: u64,
    ) -> Result<(), IssueError> {
        let size_i64 = i64::try_from(cosigned_size).map_err(|_| IssueError::Encoding)?;
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO issuances (
                    issuance_id, client_kid, request_id, body_sha256, profile, state,
                    serial, log_number, log_index, csr_der, identifiers_json,
                    not_before, not_after, certificate_pem, created_at, entry_sha256,
                    landmark_state
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, 'issued',
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, NULL, ?13, ?14,
                    'expired'
                )",
            )?;
            for row in rows {
                stmt.execute(rusqlite::params![
                    row.issuance_id,
                    row.client_kid,
                    row.request_id,
                    row.body_sha256,
                    row.profile,
                    row.serial,
                    row.log_number,
                    row.log_index,
                    row.csr_der,
                    row.identifiers_json,
                    row.not_before,
                    row.not_after,
                    row.created_at,
                    row.entry_sha256,
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO mirror_state (singleton, cosigned_size) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET cosigned_size = MAX(cosigned_size, excluded.cosigned_size)",
            [size_i64],
        )?;
        tx.commit()?;
        self.restrict()?;
        Ok(())
    }

    pub(crate) fn load_active_replays(
        &self,
        now: u64,
    ) -> Result<Vec<(String, String, u64)>, IssueError> {
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        self.conn.execute(
            "DELETE FROM replay_guard WHERE retain_until < ?1",
            [now_i64],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT kid, jti, retain_until FROM replay_guard WHERE retain_until >= ?1 ORDER BY retain_until ASC",
        )?;
        let rows = stmt.query_map([now_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (kid, jti, until) = row?;
            let until = u64::try_from(until).map_err(|_| IssueError::Encoding)?;
            out.push((kid, jti, until));
        }
        Ok(out)
    }

    /// Persists an active `(kid, jti, retain_until)` replay-guard entry in SQLite
    /// and prunes expired rows. Returns `Ok(false)` if `(kid, jti)` already existed.
    pub(crate) fn record_replay(
        &self,
        kid: &str,
        jti: &str,
        retain_until: u64,
        now: u64,
    ) -> Result<bool, IssueError> {
        let until_i64 = i64::try_from(retain_until).map_err(|_| IssueError::Encoding)?;
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        self.conn.execute(
            "DELETE FROM replay_guard WHERE retain_until < ?1",
            [now_i64],
        )?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO replay_guard (kid, jti, retain_until) VALUES (?1, ?2, ?3)",
            rusqlite::params![kid, jti, until_i64],
        )?;
        self.restrict()?;
        Ok(inserted == 1)
    }

    pub(crate) fn health_check(&self) -> Result<(), IssueError> {
        let one: i64 = self.conn.query_row("SELECT 1", [], |row| row.get(0))?;
        if one != 1 {
            return Err(IssueError::Encoding);
        }
        Ok(())
    }

    pub(crate) fn checkpoint_wal(&self) -> Result<(), IssueError> {
        let (busy, _log, _checkpointed): (i64, i64, i64) =
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 {
            return Err(IssueError::Encoding);
        }
        self.restrict()?;
        Ok(())
    }

    fn restrict(&self) -> Result<(), IssueError> {
        restrict_private(&self.path)?;
        Ok(())
    }
}

/// Dedicated WAL connection for HTTP replay state and trust bundle sequences.
///
/// Kept separate from [`Store`] so authenticated request verification never
/// contends on the issuance/checkpoint mutex.
pub(crate) struct HttpStore {
    path: PathBuf,
    conn: Connection,
}

impl HttpStore {
    pub(crate) fn open(path: &Path) -> Result<Self, IssueError> {
        let conn = Connection::open(path)?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(IssueError::Encoding);
        }
        conn.execute("PRAGMA synchronous = FULL", [])?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS bundle_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                sequence INTEGER NOT NULL CHECK (sequence > 0 AND typeof(sequence) = 'integer')
            );
            CREATE TABLE IF NOT EXISTS replay_guard (
                kid TEXT NOT NULL,
                jti TEXT NOT NULL,
                retain_until INTEGER NOT NULL,
                PRIMARY KEY (kid, jti)
            );
            CREATE INDEX IF NOT EXISTS replay_guard_retain_until ON replay_guard(retain_until);",
        )?;
        let store = Self {
            path: path.to_path_buf(),
            conn,
        };
        restrict_private(&store.path)?;
        Ok(store)
    }

    /// Reserve before signing. A failed publication may leave a gap but never
    /// reuses a sequence after a restart with the same database.
    ///
    /// The result is at least `floor` (the bundle's `issued_at`), so a restored
    /// or recreated database still moves past every sequence published before
    /// it, as long as the clock has not gone back.
    pub(crate) fn next_bundle_sequence(&self, floor: u64) -> Result<u64, IssueError> {
        let floor = i64::try_from(floor.max(1)).map_err(|_| IssueError::Encoding)?;
        let sequence: i64 = self.conn.query_row(
            "INSERT INTO bundle_state (singleton, sequence) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE
             SET sequence = max(bundle_state.sequence + 1, excluded.sequence)
             RETURNING sequence",
            [floor],
            |row| row.get(0),
        )?;
        u64::try_from(sequence).map_err(|_| IssueError::Encoding)
    }

    /// Reads the highest locally recorded bundle sequence (`0` if none yet).
    pub(crate) fn current_bundle_sequence(&self) -> Result<u64, IssueError> {
        let sequence: Option<i64> = self
            .conn
            .query_row(
                "SELECT sequence FROM bundle_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match sequence {
            Some(value) => u64::try_from(value).map_err(|_| IssueError::Encoding),
            None => Ok(0),
        }
    }

    /// Mirrors an externally reserved (HWM-authoritative) bundle sequence into
    /// SQLite `bundle_state` as a local monotonic cache/floor.
    pub(crate) fn mirror_bundle_sequence(&self, sequence: u64) -> Result<(), IssueError> {
        let seq = i64::try_from(sequence.max(1)).map_err(|_| IssueError::Encoding)?;
        self.conn.execute(
            "INSERT INTO bundle_state (singleton, sequence) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE
             SET sequence = max(bundle_state.sequence, excluded.sequence)",
            [seq],
        )?;
        restrict_private(&self.path)?;
        Ok(())
    }

    pub(crate) fn load_active_replays(
        &self,
        now: u64,
    ) -> Result<Vec<(String, String, u64)>, IssueError> {
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        self.conn.execute(
            "DELETE FROM replay_guard WHERE retain_until < ?1",
            [now_i64],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT kid, jti, retain_until FROM replay_guard WHERE retain_until >= ?1 ORDER BY retain_until ASC",
        )?;
        let rows = stmt.query_map([now_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (kid, jti, until) = row?;
            let until = u64::try_from(until).map_err(|_| IssueError::Encoding)?;
            out.push((kid, jti, until));
        }
        Ok(out)
    }

    /// Atomically prunes expired replay entries and persists `(kid, jti, retain_until)`.
    /// Returns `Ok(false)` if `(kid, jti)` was already recorded.
    pub(crate) fn record_replay(
        &mut self,
        kid: &str,
        jti: &str,
        retain_until: u64,
        now: u64,
    ) -> Result<bool, IssueError> {
        let until_i64 = i64::try_from(retain_until).map_err(|_| IssueError::Encoding)?;
        let now_i64 = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM replay_guard WHERE retain_until < ?1",
            [now_i64],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO replay_guard (kid, jti, retain_until) VALUES (?1, ?2, ?3)",
            rusqlite::params![kid, jti, until_i64],
        )?;
        tx.commit()?;
        restrict_private(&self.path)?;
        Ok(inserted == 1)
    }
}

const COLUMNS: &str = "
issuance_id, client_kid, request_id, body_sha256, profile, state,
       serial, log_number, log_index, csr_der, identifiers_json,
       not_before, not_after, certificate_pem, created_at, entry_sha256,
       landmark_certificate_pem, landmark_state";

fn ensure_schema_columns(conn: &Connection) -> Result<(), IssueError> {
    let mut stmt = conn.prepare("PRAGMA table_info(issuances)")?;
    let mut has_entry_sha256 = false;
    let mut has_landmark_pem = false;
    let mut has_landmark_state = false;
    for row in stmt.query_map([], |row| row.get::<_, String>(1))? {
        match row?.as_str() {
            "entry_sha256" => has_entry_sha256 = true,
            "landmark_certificate_pem" => has_landmark_pem = true,
            "landmark_state" => has_landmark_state = true,
            _ => {}
        }
    }
    if !has_entry_sha256 {
        conn.execute("ALTER TABLE issuances ADD COLUMN entry_sha256 BLOB", [])?;
    }
    if !has_landmark_pem {
        conn.execute(
            "ALTER TABLE issuances ADD COLUMN landmark_certificate_pem TEXT",
            [],
        )?;
    }
    if !has_landmark_state {
        conn.execute(
            "ALTER TABLE issuances ADD COLUMN landmark_state TEXT NOT NULL DEFAULT 'pending'",
            [],
        )?;
    }
    Ok(())
}

fn read_raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        issuance_id: row.get(0)?,
        client_kid: row.get(1)?,
        request_id: row.get(2)?,
        body_sha256: row.get(3)?,
        profile: row.get(4)?,
        state: row.get(5)?,
        serial: row.get(6)?,
        log_number: row.get(7)?,
        log_index: row.get(8)?,
        csr_der: row.get(9)?,
        identifiers_json: row.get(10)?,
        not_before: row.get(11)?,
        not_after: row.get(12)?,
        certificate_pem: row.get(13)?,
        created_at: row.get(14)?,
        entry_sha256: row.get(15)?,
        landmark_certificate_pem: row.get(16)?,
        landmark_state: row.get(17)?,
    })
}

fn record(raw: RawRow) -> Result<IssuanceRecord, IssueError> {
    let body_sha256 = <[u8; 32]>::try_from(raw.body_sha256).map_err(|_| IssueError::Encoding)?;
    let entry_sha256 = raw
        .entry_sha256
        .map(|bytes| <[u8; 32]>::try_from(bytes).map_err(|_| IssueError::Encoding))
        .transpose()?;
    let profile = match raw.profile.as_str() {
        "mtc-tls-server" => Profile::MtcTlsServer,
        _ => return Err(IssueError::Encoding),
    };
    let state = match raw.state.as_str() {
        "logged" => IssuanceState::Logged,
        "issued" => IssuanceState::Issued,
        _ => return Err(IssueError::Encoding),
    };
    let landmark_state = match raw.landmark_state.as_str() {
        "pending" => LandmarkState::Pending,
        "issued" => LandmarkState::Issued,
        "expired" => LandmarkState::Expired,
        _ => return Err(IssueError::Encoding),
    };
    let identifiers = serde_json::from_str::<Vec<Identifier>>(&raw.identifiers_json)
        .map_err(|_| IssueError::Encoding)?;
    Ok(IssuanceRecord {
        issuance_id: raw.issuance_id,
        client_kid: raw.client_kid,
        request_id: raw.request_id,
        body_sha256,
        entry_sha256,
        profile,
        state,
        serial: raw.serial,
        log_number: u16::try_from(raw.log_number).map_err(|_| IssueError::Encoding)?,
        index: u64::try_from(raw.log_index).map_err(|_| IssueError::Encoding)?,
        csr_der: raw.csr_der,
        identifiers,
        not_before: u64::try_from(raw.not_before).map_err(|_| IssueError::Encoding)?,
        not_after: u64::try_from(raw.not_after).map_err(|_| IssueError::Encoding)?,
        certificate_pem: raw.certificate_pem,
        landmark_certificate_pem: raw.landmark_certificate_pem,
        landmark_state,
        created_at: u64::try_from(raw.created_at).map_err(|_| IssueError::Encoding)?,
    })
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn precreate_private(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

fn restrict_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let targets = [
            path.to_path_buf(),
            sidecar_path(path, "-wal"),
            sidecar_path(path, "-shm"),
        ];
        for target in &targets {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).custom_flags(libc::O_NOFOLLOW);
            match opts.open(target) {
                Ok(file) => {
                    if !file.metadata()?.is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "database path is not a regular file",
                        ));
                    }
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
