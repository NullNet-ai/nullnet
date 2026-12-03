use crate::db::{EventRepository, EventRow};
use anyhow::{Context, Result, ensure};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

const SEND_URL: &str = "https://api.sendgrid.com/v3/mail/send";

struct Mailer {
    http: reqwest::Client,
    key: String,
    from: String,
    to: String,
    instance: String,
}

impl Mailer {
    async fn send(&self, url: &str, row: &EventRow) -> Result<()> {
        let subject = format!(
            "[Nullnet][{}][{}] {}",
            self.instance, row.severity, row.kind
        );
        let timestamp = chrono::DateTime::from_timestamp(row.timestamp, 0)
            .map_or_else(|| row.timestamp.to_string(), |t| t.to_rfc3339());
        let summary = serde_json::from_str(&row.payload)
            .ok()
            .and_then(|event| crate::event_summary::event_summary(&event))
            .map(|line| format!("{line}\n\n"))
            .unwrap_or_default();
        let body = format!("{subject}\n{timestamp}\n\n{summary}{}", row.payload);
        let mail = serde_json::json!({
            "from": {"email": self.from},
            "personalizations": [{"to": [{"email": self.to}]}],
            "subject": subject,
            "content": [{"type": "text/plain", "value": body}]
        });
        let response = self
            .http
            .post(url)
            .bearer_auth(&self.key)
            .json(&mail)
            .send()
            .await?;
        ensure!(
            response.status() == reqwest::StatusCode::ACCEPTED,
            "SendGrid returned {}",
            response.status()
        );
        Ok(())
    }
}

pub(crate) async fn start(events: EventRepository, database: &str) -> Option<watch::Sender<()>> {
    let setting = |name| std::env::var(name).unwrap_or_default().trim().to_owned();
    let (key, from, to) = (
        setting("SENDGRID_API_KEY"),
        setting("EMAIL_ALERT_FROM"),
        setting("EMAIL_ALERT_TO"),
    );
    if key.is_empty() || from.is_empty() || to.is_empty() {
        if !(key.is_empty() && from.is_empty() && to.is_empty()) {
            eprintln!(
                "Email alerts disabled: set SENDGRID_API_KEY, EMAIL_ALERT_FROM and EMAIL_ALERT_TO together"
            );
        }
        return None;
    }
    let instance = crate::env::UI_TLS_DOMAIN
        .clone()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_else(|| "nullnet-server".into());
    let result = async {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mailer = Mailer {
            http,
            key,
            from,
            to,
            instance: instance.trim().to_owned(),
        };
        let path = PathBuf::from(format!("{database}.email-alert-cursor"));
        let cursor = load_cursor(&events, &path).await?;
        let (wake, commits) = watch::channel(());
        tokio::spawn(run(
            events,
            mailer,
            SEND_URL.to_owned(),
            path,
            cursor,
            commits,
        ));
        Ok::<_, anyhow::Error>(wake)
    }
    .await;
    result
        .map_err(|e| eprintln!("Email alerts disabled: {e:#}"))
        .ok()
}

async fn load_cursor(events: &EventRepository, path: &Path) -> Result<i64> {
    let latest = events
        .latest_id()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?;
    match tokio::fs::read_to_string(path).await {
        Ok(value) => {
            let id: i64 = value
                .trim()
                .parse()
                .context("invalid email alert checkpoint")?;
            ensure!(id >= 0, "negative email alert checkpoint");
            if id <= latest {
                return Ok(id);
            }
            eprintln!(
                "Email alert checkpoint #{id} ahead of database #{latest}; resuming from restored events"
            );
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    save_cursor(path, latest).await?;
    Ok(latest)
}

async fn save_cursor(path: &Path, id: i64) -> Result<()> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let tmp = path.with_extension("email-alert-cursor.tmp");
        let mut file = std::fs::File::create(&tmp)?;
        writeln!(file, "{id}")?;
        file.sync_all()?;
        std::fs::rename(tmp, &path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(parent)?.sync_all()
    })
    .await??;
    Ok(())
}

async fn run(
    events: EventRepository,
    mailer: Mailer,
    url: String,
    path: PathBuf,
    mut cursor: i64,
    mut commits: watch::Receiver<()>,
) {
    loop {
        let rows = match events.alerts_after(cursor).await {
            Err(error) => {
                eprintln!(
                    "Cannot read email alerts after event #{cursor}: {}. Retrying once in 5s.",
                    error.to_str()
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                events.alerts_after(cursor).await
            }
            rows => rows,
        };
        match rows {
            Ok(rows) if !rows.is_empty() => {
                for row in rows {
                    if let Err(e) = mailer.send(&url, &row).await {
                        eprintln!("Email alert for event #{} failed: {e:#}", row.id);
                    }
                    if let Err(e) = save_cursor(&path, row.id).await {
                        eprintln!(
                            "Email alerts stopped at event #{}: cannot save checkpoint: {e:#}. Restart the server after correcting the error.",
                            row.id
                        );
                        return;
                    }
                    cursor = row.id;
                }
                continue;
            }
            Err(e) => eprintln!(
                "Cannot read email alerts after event #{cursor}: {}",
                e.to_str()
            ),
            Ok(_) => {}
        }
        if commits.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::Db,
        events::{Event, EventStore},
    };
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn committed_alerts_advance_past_send_failure_and_resume_in_order() {
        let dir = std::env::temp_dir().join(format!("nullnet-email-{}", uuid::Uuid::new_v4()));
        let mut db = Db::open(dir.join("test.db").to_str().unwrap())
            .await
            .unwrap();
        let checkpoint = dir.join("test.db.email-alert-cursor");
        let store = EventStore::new();
        let (wake, commits) = watch::channel(());
        db.email_alert_commits = Some(wake);
        store.attach_db(db.clone());
        let warning = |ip: &str| Event::node_disconnected(ip.into(), Vec::new());
        store.emit(warning("old")).await;
        store.flush().await;
        let cursor = load_cursor(&db.events(), &checkpoint).await.unwrap();
        assert_eq!(cursor, 1);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v3/mail/send", listener.local_addr().unwrap());
        let (tx, mut requests) = mpsc::unbounded_channel();
        let handler = move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let tx = tx.clone();
            async move {
                assert_eq!(headers["authorization"], "Bearer test-only");
                assert_eq!(
                    body["personalizations"][0]["to"][0]["email"],
                    "ops@example.test"
                );
                let message = body["content"][0]["value"].as_str().unwrap();
                tx.send(message.to_owned()).unwrap();
                if message.contains("first") {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::ACCEPTED
                }
            }
        };
        let http = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route("/v3/mail/send", post(handler)),
            )
            .await
            .unwrap();
        });
        let mailer = || Mailer {
            http: reqwest::Client::new(),
            key: "test-only".into(),
            from: "sender@example.test".into(),
            to: "ops@example.test".into(),
            instance: "test".into(),
        };
        let worker = tokio::spawn(run(
            db.events(),
            mailer(),
            url.clone(),
            checkpoint.clone(),
            cursor,
            commits,
        ));
        store
            .emit(Event::node_connected("informational".into()))
            .await;
        store
            .emit(Event::node_disconnected("first".into(), vec!["api".into()]))
            .await;
        store
            .emit(Event::net_id_pool_exhausted("second".into(), "node".into()))
            .await;
        store.flush().await;
        for expected in [
            "\n\nfirst · unavailable: api\n\n{",
            "\n\nsecond · node\n\n{",
        ] {
            let body = tokio::time::timeout(Duration::from_secs(8), requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(body.contains(expected), "{body}");
            assert!(chrono::DateTime::parse_from_rfc3339(body.lines().nth(1).unwrap()).is_ok());
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while tokio::fs::read_to_string(&checkpoint).await.unwrap().trim() != "4" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        let _ = worker.await;

        store.emit(warning("offline")).await;
        store.flush().await;
        let cursor = load_cursor(&db.events(), &checkpoint).await.unwrap();
        let receiver = db.email_alert_commits.as_ref().unwrap().subscribe();
        // Make the first backlog read fail, then restore the table without a new alert.
        use diesel::{Connection, RunQueryDsl, SqliteConnection};
        let mut sql = SqliteConnection::establish(dir.join("test.db").to_str().unwrap()).unwrap();
        diesel::sql_query("ALTER TABLE events RENAME TO unavailable_events")
            .execute(&mut sql)
            .unwrap();
        let mut worker = Box::pin(run(
            db.events(),
            mailer(),
            url,
            checkpoint,
            cursor,
            receiver,
        ));
        assert!(futures::poll!(&mut worker).is_pending());
        let resumed = tokio::spawn(worker);
        drop(db.hold_connection().await);
        diesel::sql_query("ALTER TABLE unavailable_events RENAME TO events")
            .execute(&mut sql)
            .unwrap();
        let body = tokio::time::timeout(Duration::from_secs(10), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(body.contains("offline"), "{body}");
        store.shutdown().await;
        drop(store);
        drop(db);
        tokio::time::timeout(Duration::from_secs(5), resumed)
            .await
            .unwrap()
            .unwrap();
        http.abort();
        assert!(requests.try_recv().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
