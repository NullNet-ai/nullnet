use super::Db;
use diesel::{OptionalExtension, QueryableByName, sql_types::Text};
use diesel_async::RunQueryDsl;
use nullnet_liberror::{Error, ErrorHandler, Location, location};

#[derive(QueryableByName, Default)]
pub(crate) struct AlertSettings {
    #[diesel(sql_type = Text)]
    pub(crate) sender: String,
    #[diesel(sql_type = Text)]
    pub(crate) recipient: String,
    #[diesel(sql_type = Text)]
    pub(crate) encrypted_key: String,
}

impl Db {
    pub(crate) async fn alert_settings(&self) -> Result<Option<AlertSettings>, Error> {
        diesel::sql_query(
            "SELECT sender, recipient, encrypted_key FROM email_alert_settings WHERE id = 1",
        )
        .get_result(&mut *self.conn.lock().await)
        .await
        .optional()
        .handle_err(location!())
    }

    pub(crate) async fn save_alert_settings(&self, settings: &AlertSettings) -> Result<(), Error> {
        diesel::sql_query(
            "INSERT INTO email_alert_settings (id, sender, recipient, encrypted_key)
            VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sender = excluded.sender,
            recipient = excluded.recipient, encrypted_key = excluded.encrypted_key",
        )
        .bind::<Text, _>(&settings.sender)
        .bind::<Text, _>(&settings.recipient)
        .bind::<Text, _>(&settings.encrypted_key)
        .execute(&mut *self.conn.lock().await)
        .await
        .handle_err(location!())?;
        Ok(())
    }
}
