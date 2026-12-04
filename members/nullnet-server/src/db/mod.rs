//! SQLite-backed storage for the server. All database access (schema,
//! migrations, repositories) is contained in this module; callers only see
//! [`Db`] and the repository types it hands out.
//!
//! `certs.rs` still owns the on-disk file storage it always has; nothing
//! calls into `CertRepository` yet, so that part of this module's API
//! surface is unused until that migration happens. `stacks`/`services`/
//! `service_triggers`/`routes` back per-stack
//! service config (issue #140) as normalized rows — the on-disk
//! `./services/*.toml` files are no longer read at all; move config in or
//! out as TOML text via the Config page's Export/Import buttons (or
//! `GET`/`POST /api/service-config/{stack}/export`/`import`). The auth
//! repositories
//! (`users`/`user_scopes`/`refresh_tokens`/`login_attempts`) back the
//! server's JWT auth system and are fully wired up, as is `events` (durable
//! storage for `crate::events::Event`) and `sessions` (ingress/egress
//! session history behind the UI's Sessions page) — both pruned by
//! `retention.rs`.
#![allow(dead_code)]

mod certs;
mod email_alert_settings;
mod events;
pub(crate) use email_alert_settings::AlertSettings;
mod login_attempts;
mod models;
mod observations;
mod refresh_tokens;
mod schema;
mod session_mutations;
mod sessions;
mod stacks;
mod user_scopes;
mod users;

pub(crate) use certs::CertRepository;
pub(crate) use events::{EventInsert, EventRepository};
pub(crate) use login_attempts::LoginAttemptRepository;
/// Only the session-history tests read rows back as a typed struct; production
/// code goes through `SessionStore`, which hands out `SessionRecordJson`.
#[cfg(test)]
pub(crate) use models::SessionRow;
pub(crate) use models::{EventRow, NewSessionRow};
pub(crate) use models::{RouteRow, ServiceRow, ServiceTriggerRow};
pub(crate) use observations::{ObservationRepository, ObservationRow, ObservedEdge};
pub(crate) use refresh_tokens::RefreshTokenRepository;
pub(crate) use session_mutations::SessionMutation;
pub(crate) use sessions::{SessionGeo, SessionRepository};
pub(crate) use stacks::{RouteInsert, ServiceInsert, StackRepository};
pub(crate) use user_scopes::ScopeRepository;
pub(crate) use users::UserRepository;

use diesel::Connection;
use diesel::sqlite::SqliteConnection;
use diesel_async::sync_connection_wrapper::SyncConnectionWrapper;
use diesel_async::{AsyncConnection, RunQueryDsl};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use std::sync::Arc;
use tokio::sync::Mutex;

const MIGRATIONS: EmbeddedMigrations = embed_migrations!("src/db/migrations");

type AsyncSqlite = SyncConnectionWrapper<SqliteConnection>;

/// Shared handle to the server's SQLite database. Cloning is cheap (an
/// `Arc` around a single mutex-guarded connection) and hands out
/// [`CertRepository`]/[`StackRepository`] instances for typed access.
#[derive(Clone)]
pub(crate) struct Db {
    pub(crate) alert_controller: Option<Arc<Mutex<crate::email_alerts::AlertController>>>,
    pub(crate) email_alert_commits: Option<tokio::sync::watch::Sender<()>>,
    conn: Arc<Mutex<AsyncSqlite>>,
}

impl Db {
    /// Open (creating if absent) the SQLite database at `database_url`,
    /// running any pending migrations before the connection is handed out.
    pub(crate) async fn open(database_url: &str) -> Result<Self, Error> {
        if let Some(parent) = std::path::Path::new(database_url).parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent)
                .await
                .handle_err(location!())?;
        }

        // Migrations run through a plain synchronous connection: diesel_migrations'
        // `MigrationHarness` is only implemented for synchronous `diesel::Connection`s.
        let url = database_url.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut conn = SqliteConnection::establish(&url).handle_err(location!())?;
            conn.run_pending_migrations(MIGRATIONS)
                .handle_err(location!())?;
            Ok::<(), Error>(())
        })
        .await
        .handle_err(location!())??;

        let mut conn = AsyncSqlite::establish(database_url)
            .await
            .handle_err(location!())?;
        // one writer at a time (serialized by `conn`'s mutex) + concurrent readers
        diesel::sql_query("PRAGMA journal_mode = WAL;")
            .execute(&mut conn)
            .await
            .handle_err(location!())?;
        // SQLite ignores FK constraints per-connection unless told otherwise;
        // the auth tables' ON DELETE CASCADE (and dns_credentials' existing
        // one) depend on this being set.
        diesel::sql_query("PRAGMA foreign_keys = ON;")
            .execute(&mut conn)
            .await
            .handle_err(location!())?;

        let conn = Arc::new(Mutex::new(conn));
        Ok(Self {
            conn,
            email_alert_commits: None,
            alert_controller: None,
        })
    }

    pub(crate) fn certs(&self) -> CertRepository {
        CertRepository::new(self.conn.clone())
    }

    pub(crate) fn stacks(&self) -> StackRepository {
        StackRepository::new(self.conn.clone())
    }

    pub(crate) fn users(&self) -> UserRepository {
        UserRepository::new(self.conn.clone())
    }

    pub(crate) fn scopes(&self) -> ScopeRepository {
        ScopeRepository::new(self.conn.clone())
    }

    pub(crate) fn refresh_tokens(&self) -> RefreshTokenRepository {
        RefreshTokenRepository::new(self.conn.clone())
    }

    pub(crate) fn login_attempts(&self) -> LoginAttemptRepository {
        LoginAttemptRepository::new(self.conn.clone())
    }

    pub(crate) fn events(&self) -> EventRepository {
        EventRepository::new(self.conn.clone())
    }

    pub(crate) fn observations(&self) -> ObservationRepository {
        ObservationRepository::new(self.conn.clone())
    }

    pub(crate) fn sessions(&self) -> SessionRepository {
        SessionRepository::new(self.conn.clone())
    }

    #[cfg(test)]
    pub(crate) async fn set_query_only(&self, enabled: bool) {
        use diesel_async::SimpleAsyncConnection;
        self.conn
            .lock()
            .await
            .batch_execute(if enabled {
                "PRAGMA query_only=ON"
            } else {
                "PRAGMA query_only=OFF"
            })
            .await
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) async fn hold_connection(&self) -> impl Send + '_ {
        self.conn.lock().await
    }
}

/// Unix seconds, for `updated_at` columns.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::Db;
    use diesel::QueryableByName;
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;

    #[derive(QueryableByName)]
    struct TableCount {
        #[diesel(sql_type = BigInt)]
        count: i64,
    }

    #[tokio::test]
    async fn open_runs_migrations_and_is_reusable() {
        let dir = tempfile_dir();
        let path = dir.join("test.db");
        let db = Db::open(path.to_str().unwrap()).await.unwrap();
        // reopening the same file should be a no-op migration-wise
        drop(db);
        let db = Db::open(path.to_str().unwrap()).await.unwrap();
        assert!(db.certs().domains().await.unwrap().is_empty());

        let mut conn = db.conn.lock().await;
        let legacy: TableCount = diesel::sql_query(
            "SELECT COUNT(*) AS count FROM sqlite_master \
             WHERE type = 'table' AND name = 'service_dependencies'",
        )
        .get_result(&mut *conn)
        .await
        .unwrap();
        assert_eq!(legacy.count, 0);
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nullnet-server-db-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
