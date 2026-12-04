use crate::{
    crypto,
    db::{AlertSettings, Db, EventRepository, EventRow},
};
use anyhow::{Context, Result, ensure};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const SEND_URL: &str = "https://api.sendgrid.com/v3/mail/send";

struct Mailer {
    http: reqwest::Client,
    key: String,
    from: String,
    to: String,
    instance: String,
    dashboard_host: Option<String>,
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
        let mut body = format!("{subject}\n\n{timestamp}\n\n{summary}{}", row.payload);
        if let Some(host) = &self.dashboard_host {
            let port = crate::http_server::HTTP_PORT;
            body.push_str(&format!(
                "\n\nView in Nullnet: https://{host}:{port}/events?kind={}&severity={}",
                row.kind, row.severity
            ));
        }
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

type Worker = (
    watch::Sender<Option<Arc<Mailer>>>,
    tokio::task::JoinHandle<Result<(), &'static str>>,
);

pub(crate) struct AlertController {
    pub(crate) cipher: Option<crypto::Encryptor>,
    path: PathBuf,
    send_url: String,
    http: reqwest::Client,
    instance: String,
    worker: Option<Worker>,
    stopped_reason: Option<&'static str>,
}

impl AlertController {
    fn mailer(&self, key: String, settings: &AlertSettings) -> Arc<Mailer> {
        Arc::new(Mailer {
            http: self.http.clone(),
            key,
            from: settings.sender.clone(),
            to: settings.recipient.clone(),
            instance: self.instance.clone(),
            dashboard_host: crate::env::UI_TLS_DOMAIN.clone(),
        })
    }

    pub(crate) async fn stopped_reason(&mut self) -> Option<&'static str> {
        if let Some((_, task)) = &mut self.worker
            && task.is_finished()
        {
            self.stopped_reason = Some(match task.await {
                Ok(Err(reason)) => reason,
                _ => {
                    "The alert worker exited unexpectedly. Check the server journal and save to resume."
                }
            });
            self.worker = None;
        }
        self.stopped_reason
    }

    async fn prepare_worker(&self, db: &Db, fresh: bool) -> Result<(i64, watch::Receiver<()>)> {
        let commits = db
            .email_alert_commits
            .as_ref()
            .context("missing alert channel")?
            .subscribe();
        let cursor = if fresh {
            db.events()
                .latest_id()
                .await
                .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?
        } else {
            load_cursor(&db.events(), &self.path).await?
        };
        save_cursor(&self.path, cursor).await?;
        Ok((cursor, commits))
    }

    fn start_worker(
        &mut self,
        db: &Db,
        mailer: Arc<Mailer>,
        (cursor, commits): (i64, watch::Receiver<()>),
    ) {
        let (tx, rx) = watch::channel(Some(mailer));
        let task = tokio::spawn(run(
            db.events(),
            rx,
            self.send_url.clone(),
            self.path.clone(),
            cursor,
            commits,
        ));
        self.worker = Some((tx, task));
        self.stopped_reason = None;
    }

    pub(crate) async fn save(
        &mut self,
        db: &Db,
        sender: String,
        recipient: String,
        key: String,
    ) -> Result<()> {
        let old = db
            .alert_settings()
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?
            .unwrap_or_default();
        let cipher = self
            .cipher
            .as_ref()
            .context("missing email encryption key")?;
        let enabled = !old.encrypted_key.is_empty();
        let (key, encrypted_key) = if key.is_empty() {
            let plaintext = cipher
                .decrypt(&old.encrypted_key)
                .map_err(|_| anyhow::anyhow!("stored key unavailable"))?;
            (plaintext, old.encrypted_key)
        } else {
            let encrypted = cipher
                .encrypt(&key)
                .map_err(|_| anyhow::anyhow!("key encryption failed"))?;
            (key, encrypted)
        };
        let settings = AlertSettings {
            sender,
            recipient,
            encrypted_key,
        };
        self.stopped_reason().await;
        let prepared = if self.worker.is_none() {
            Some(self.prepare_worker(db, !enabled).await?)
        } else {
            None
        };
        db.save_alert_settings(&settings)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?;
        let mailer = self.mailer(key, &settings);
        if let Some(prepared) = prepared {
            self.start_worker(db, mailer, prepared);
        } else if let Some((tx, _)) = &self.worker {
            tx.send_replace(Some(mailer));
        }
        Ok(())
    }

    pub(crate) async fn disable(&mut self, db: &Db) -> Result<()> {
        db.save_alert_settings(&AlertSettings::default())
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?;
        if let Some((tx, task)) = self.worker.take() {
            tx.send_replace(None);
            let _ = task.await;
        }
        self.stopped_reason = None;
        Ok(())
    }
}

pub(crate) async fn start(db: &mut Db, database: &str) -> Result<()> {
    let cipher = match std::env::var_os("EMAIL_ALERT_ENCRYPTION_KEY") {
        None => None,
        Some(_) => match crypto::parse_key_from_env("EMAIL_ALERT_ENCRYPTION_KEY") {
            Ok(key) => Some(crypto::Encryptor::new(&key)),
            Err(_) => {
                eprintln!(
                    "Invalid EMAIL_ALERT_ENCRYPTION_KEY; use a random 32-byte key encoded as 64 hex digits"
                );
                None
            }
        },
    };
    let mut controller = AlertController {
        cipher,
        send_url: SEND_URL.into(),
        path: PathBuf::from(format!("{database}.email-alert-cursor")),
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        instance: crate::env::UI_TLS_DOMAIN
            .clone()
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .unwrap_or_else(|| "nullnet-server".into())
            .trim()
            .to_owned(),
        worker: None,
        stopped_reason: None,
    };
    db.email_alert_commits = Some(watch::channel(()).0);
    let settings = db
        .alert_settings()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.to_str()))?;
    if let Some(settings) = settings.filter(|s| !s.encrypted_key.is_empty()) {
        match controller
            .cipher
            .as_ref()
            .and_then(|cipher| cipher.decrypt(&settings.encrypted_key).ok())
        {
            Some(key) => match controller.prepare_worker(db, false).await {
                Ok(prepared) => {
                    controller.start_worker(db, controller.mailer(key, &settings), prepared)
                }
                Err(e) => {
                    controller.stopped_reason = Some(
                        "Nullnet couldn’t open its saved email progress. Check the server journal for the file error, then click Save to retry.",
                    );
                    eprintln!("Cannot start email alerts: {e:#}");
                }
            },
            None => {
                let reason = "The saved SendGrid key could not be decrypted. Restore EMAIL_ALERT_ENCRYPTION_KEY and restart, or enter a replacement SendGrid key.";
                controller.stopped_reason = Some(reason);
                eprintln!("{reason}");
            }
        }
    }
    db.alert_controller = Some(Arc::new(tokio::sync::Mutex::new(controller)));
    Ok(())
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
    mut mailers: watch::Receiver<Option<Arc<Mailer>>>,
    url: String,
    path: PathBuf,
    mut cursor: i64,
    mut commits: watch::Receiver<()>,
) -> Result<(), &'static str> {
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
                    let Some(mailer) = mailers.borrow_and_update().clone() else {
                        return Ok(());
                    };
                    if let Err(e) = mailer.send(&url, &row).await {
                        eprintln!("Email alert for event #{} failed: {e:#}", row.id);
                    }
                    if let Err(e) = save_cursor(&path, row.id).await {
                        eprintln!(
                            "Email alerts stopped at event #{}: cannot save checkpoint: {e:#}. Save the email alert settings after correcting the error.",
                            row.id
                        );
                        return Err(
                            "Nullnet couldn’t record which event it last emailed. Check that the server can write to its data directory, then click Save to retry.",
                        );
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
        tokio::select! {
            result = commits.changed() => if result.is_err() { return Ok(()) },
            result = mailers.changed() => if result.is_err() || mailers.borrow().is_none() { return Ok(()) },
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
    async fn checkpoint_failure_is_visible_and_failed_recovery_preserves_settings() {
        let dir =
            std::env::temp_dir().join(format!("nullnet-alert-recovery-{}", uuid::Uuid::new_v4()));
        let mut db = Db::open(dir.join("test.db").to_str().unwrap())
            .await
            .unwrap();
        db.email_alert_commits = Some(watch::channel(()).0);
        let store = EventStore::new();
        store.attach_db(db.clone());
        let path = dir.join("cursor");
        let mut controller = AlertController {
            cipher: Some(crypto::Encryptor::new(&[8; 32])),
            path: path.clone(),
            send_url: "http://127.0.0.1:0".into(),
            http: reqwest::Client::new(),
            instance: "test".into(),
            worker: None,
            stopped_reason: None,
        };
        controller
            .save(
                &db,
                "first@example.test".into(),
                "ops@example.test".into(),
                "original".into(),
            )
            .await
            .unwrap();
        let original = db.alert_settings().await.unwrap().unwrap();
        let tmp = path.with_extension("email-alert-cursor.tmp");
        std::fs::create_dir(&tmp).unwrap();
        store
            .emit(Event::node_disconnected(
                "checkpoint-failure".into(),
                vec![],
            ))
            .await;
        store.flush().await;
        let reason = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(reason) = controller.stopped_reason().await {
                    break reason;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(reason.contains("couldn’t record"));
        assert!(
            controller
                .save(
                    &db,
                    "new@example.test".into(),
                    "new@example.test".into(),
                    "replacement".into()
                )
                .await
                .is_err()
        );
        assert_eq!(
            db.alert_settings().await.unwrap().unwrap().encrypted_key,
            original.encrypted_key
        );
        std::fs::write(&path, "invalid checkpoint").unwrap();
        assert!(
            controller
                .save(
                    &db,
                    "new@example.test".into(),
                    "new@example.test".into(),
                    "replacement".into()
                )
                .await
                .is_err()
        );
        let saved = db.alert_settings().await.unwrap().unwrap();
        assert_eq!(
            (saved.sender, saved.recipient, saved.encrypted_key),
            (original.sender, original.recipient, original.encrypted_key)
        );
        std::fs::remove_dir(tmp).unwrap();
        std::fs::write(path, "0").unwrap();
        controller
            .save(
                &db,
                "new@example.test".into(),
                "ops@example.test".into(),
                String::new(),
            )
            .await
            .unwrap();
        assert_eq!(controller.stopped_reason().await, None);
        controller.disable(&db).await.unwrap();
        store.shutdown().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn saved_settings_rotate_live_and_disable_delivery() {
        let dir =
            std::env::temp_dir().join(format!("nullnet-alert-settings-{}", uuid::Uuid::new_v4()));
        let mut db = Db::open(dir.join("test.db").to_str().unwrap())
            .await
            .unwrap();
        db.email_alert_commits = Some(watch::channel(()).0);
        let store = EventStore::new();
        store.attach_db(db.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mail", listener.local_addr().unwrap());
        let (tx, mut requests) = mpsc::unbounded_channel();
        let handler = move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let tx = tx.clone();
            async move {
                tx.send((headers["authorization"].to_str().unwrap().to_owned(), body))
                    .unwrap();
                StatusCode::ACCEPTED
            }
        };
        let mock = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/mail", post(handler)))
                .await
                .unwrap();
        });
        let mut controller = AlertController {
            cipher: Some(crypto::Encryptor::new(&[8; 32])),
            path: dir.join("cursor"),
            send_url: url,
            http: reqwest::Client::new(),
            instance: "test".into(),
            worker: None,
            stopped_reason: None,
        };
        store
            .emit(Event::node_disconnected("before-enable".into(), vec![]))
            .await;
        store.flush().await;
        for (input, expected, recipient) in [
            ("first-key", "first-key", "one@example.test"),
            ("", "first-key", "two@example.test"),
            ("replacement-key", "replacement-key", "two@example.test"),
        ] {
            controller
                .save(
                    &db,
                    "from@example.test".into(),
                    recipient.into(),
                    input.into(),
                )
                .await
                .unwrap();
            let saved = db.alert_settings().await.unwrap().unwrap();
            assert_ne!(saved.encrypted_key, expected);
            assert_eq!(
                controller
                    .cipher
                    .as_ref()
                    .unwrap()
                    .decrypt(&saved.encrypted_key)
                    .unwrap(),
                expected
            );
            store
                .emit(Event::node_disconnected("after-enable".into(), vec![]))
                .await;
            store.flush().await;
            let (auth, mail) = tokio::time::timeout(Duration::from_secs(5), requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(auth, format!("Bearer {expected}"));
            assert_eq!(mail["personalizations"][0]["to"][0]["email"], recipient);
            assert!(
                mail["content"][0]["value"]
                    .as_str()
                    .unwrap()
                    .contains("after-enable")
            );
        }
        controller.disable(&db).await.unwrap();
        assert!(
            db.alert_settings()
                .await
                .unwrap()
                .unwrap()
                .encrypted_key
                .is_empty()
        );
        store
            .emit(Event::node_disconnected("while-disabled".into(), vec![]))
            .await;
        store.flush().await;
        controller
            .save(
                &db,
                "from@example.test".into(),
                "three@example.test".into(),
                "new-key".into(),
            )
            .await
            .unwrap();
        store
            .emit(Event::node_disconnected("re-enabled".into(), vec![]))
            .await;
        store.flush().await;
        let (_, mail) = tokio::time::timeout(Duration::from_secs(5), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            mail["content"][0]["value"]
                .as_str()
                .unwrap()
                .contains("re-enabled")
        );
        controller.disable(&db).await.unwrap();
        store.shutdown().await;
        mock.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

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
                let (content, footer) = message.rsplit_once("\n\n").unwrap();
                let payload: serde_json::Value =
                    serde_json::from_str(content.rsplit_once("\n\n").unwrap().1).unwrap();
                let kind = payload["type"].as_str().unwrap();
                let severity = body["subject"]
                    .as_str()
                    .unwrap()
                    .split(']')
                    .nth(2)
                    .unwrap()
                    .trim_start_matches('[');
                assert_eq!(
                    footer,
                    format!(
                        "View in Nullnet: https://control.example.test:8080/events?kind={kind}&severity={severity}"
                    )
                );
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
            dashboard_host: Some("control.example.test".into()),
        };
        let (_mailer_tx, mailers) = watch::channel(Some(Arc::new(mailer())));
        let worker = tokio::spawn(run(
            db.events(),
            mailers.clone(),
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
            assert_eq!(body.lines().nth(1), Some(""));
            assert!(chrono::DateTime::parse_from_rfc3339(body.lines().nth(2).unwrap()).is_ok());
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
            mailers.clone(),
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
            .unwrap()
            .unwrap();
        http.abort();
        assert!(requests.try_recv().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
