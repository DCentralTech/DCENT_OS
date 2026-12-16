//! The daemon publishes the running owner's view. Only a claimed admin
//! session can confirm that view. Pool and fleet writers never call this API.
use axum::{http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, sync::{Mutex, OnceLock}, time::{Duration, Instant}};

struct Disclosure {
    token: String,
    session: [u8; 32],
    scope: String,
    issued: Instant,
}
static VIEWS: Mutex<VecDeque<Disclosure>> = Mutex::new(VecDeque::new());

fn admin_session(headers: &HeaderMap) -> Option<[u8; 32]> {
    let bearer = headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    crate::auth::role_for_token(bearer)?.can_write().then(|| Sha256::digest(bearer).into())
}

pub struct OwnerControl {
    pub describe: fn() -> anyhow::Result<Value>,
    pub change: fn(&str, &str) -> anyhow::Result<()>,
}

static OWNER: OnceLock<OwnerControl> = OnceLock::new();

pub fn register(control: OwnerControl) -> anyhow::Result<()> {
    OWNER.set(control).map_err(|_| anyhow::anyhow!("mining owner already registered"))
}

pub async fn get(headers: HeaderMap) -> Response {
    let Some(owner) = OWNER.get() else {
        return Json(json!({"available": false})).into_response();
    };
    match tokio::task::spawn_blocking(owner.describe).await {
        Ok(Ok(mut view)) => {
            if let Some(scope) = view["disclosure"].as_str().map(str::to_owned) {
                view["disclosure"] = Value::Null;
                if let Some(session) = admin_session(&headers) {
                    let token = uuid::Uuid::new_v4().to_string();
                    let mut views = VIEWS.lock().unwrap_or_else(|e| e.into_inner());
                    views.retain(|v| v.issued.elapsed() < Duration::from_secs(120));
                    if views.len() == 32 { views.pop_front(); }
                    views.push_back(Disclosure { token: token.clone(), session, scope, issued: Instant::now() });
                    view["disclosure"] = Value::String(token);
                }
            }
            Json(view).into_response()
        },
        _ => Json(json!({"available": false, "reason": "Installed mining-route evidence unavailable"})).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerAction {
    action: String,
    disclosure: String,
}

pub async fn post(headers: HeaderMap, Json(body): Json<OwnerAction>) -> Response {
    let Some(session) = admin_session(&headers) else {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "Sign in as the device owner"}))).into_response();
    };
    let Some(owner) = OWNER.get() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "Mining owner unavailable"}))).into_response();
    };
    let outcome = tokio::task::spawn_blocking(move || {
        // Consume the session-bound disclosure under the same fence as the
        // write. Revocation invalidates any previously displayed acceptance.

        let _guard = crate::atomic_io::config_write_lock();
        let mut views = VIEWS.lock().unwrap_or_else(|e| e.into_inner());
        let index = views.iter().position(|v| v.session == session && v.token == body.disclosure
            && v.issued.elapsed() < Duration::from_secs(120)).ok_or_else(|| anyhow::anyhow!("stale disclosure"))?;
        let view = views.remove(index).expect("matching disclosure");
        (owner.change)(&body.action, &view.scope)?;
        views.clear();
        Ok::<(), anyhow::Error>(())
    }).await;
    match outcome {
        Ok(Ok(())) => {
            crate::cold_activation::request_initial_idle_activation();
            get(headers).await
        }
        _ => (StatusCode::CONFLICT, Json(json!({"error": "Review the current device, image and risk again"}))).into_response(),
    }
}
