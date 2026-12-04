use super::{
    AppState,
    auth::{AuthContext, require_admin},
};
use axum::{
    Json,
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct Settings {
    sender: String,
    recipient: String,
    key_configured: bool,
    encryption_ready: bool,
    stopped_reason: Option<&'static str>,
}

#[derive(Deserialize)]
pub(crate) struct Update {
    sender: String,
    recipient: String,
    #[serde(default)]
    api_key: String,
}

pub(crate) async fn get(
    Extension(ctx): Extension<AuthContext>,
    State(state): State<AppState>,
) -> Response {
    if let Err(response) = require_admin(&ctx) {
        return response;
    }
    let Some(controller) = &state.db.alert_controller else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut controller = controller.lock().await;
    match state.db.alert_settings().await {
        Ok(settings) => {
            let settings = settings.unwrap_or_default();
            Json(Settings {
                sender: settings.sender,
                recipient: settings.recipient,
                key_configured: !settings.encrypted_key.is_empty(),
                encryption_ready: controller.cipher.is_some(),
                stopped_reason: controller.stopped_reason().await,
            })
            .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn mailbox(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && value.len() <= 254
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&c))
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(crate) async fn save(
    Extension(ctx): Extension<AuthContext>,
    State(state): State<AppState>,
    Json(update): Json<Update>,
) -> Response {
    if let Err(response) = require_admin(&ctx) {
        return response;
    }
    let sender = update.sender.trim();
    let recipient = update.recipient.trim();
    if !mailbox(sender) || !mailbox(recipient) {
        return (
            StatusCode::BAD_REQUEST,
            "Enter one email address in each address field.",
        )
            .into_response();
    }
    let key = update.api_key.trim();
    if !key.bytes().all(|c| c.is_ascii_graphic()) || key.len() > 1024 {
        return (StatusCode::BAD_REQUEST, "Invalid SendGrid API key.").into_response();
    }
    let Some(controller) = &state.db.alert_controller else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut controller = controller.lock().await;
    if controller.cipher.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Set EMAIL_ALERT_ENCRYPTION_KEY on the server first.",
        )
            .into_response();
    }
    if key.is_empty() {
        match state.db.alert_settings().await {
            Ok(Some(s)) if !s.encrypted_key.is_empty() => {}
            Ok(_) => return (StatusCode::BAD_REQUEST, "Enter a SendGrid API key.").into_response(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    match controller
        .save(&state.db, sender.into(), recipient.into(), key.into())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            eprintln!("Cannot apply email alert settings: {e:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not apply email alert settings. Check the server journal.",
            )
                .into_response()
        }
    }
}

pub(crate) async fn disable(
    Extension(ctx): Extension<AuthContext>,
    State(state): State<AppState>,
) -> Response {
    if let Err(response) = require_admin(&ctx) {
        return response;
    }
    let Some(controller) = &state.db.alert_controller else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match controller.lock().await.disable(&state.db).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            eprintln!("Cannot disable email alerts: {e:#}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
