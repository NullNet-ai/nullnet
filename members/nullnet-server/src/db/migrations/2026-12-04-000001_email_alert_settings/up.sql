CREATE TABLE email_alert_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    encrypted_key TEXT NOT NULL
);
