//! Narrow request provenance for the exact, admitted BB operator cutoff.
//! The standard authentication middleware still runs on the original method,
//! URI, headers and peer. The marker conveys no session or role authority.
use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};
use dcentrald_hal::platform::HardwareMutationGate;
use dcentrald_thermal::curtailment::bb_sleep::{BbSleepRequest, BbSleepState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Sleep,
    Wake,
}

impl Action {
    fn requested(method: &Method, uri: &Uri) -> Option<Self> {
        if method != Method::POST || uri.query().is_some() {
            return None;
        }
        match uri.path() {
            "/api/action/sleep" => Some(Self::Sleep),
            "/api/action/wake" => Some(Self::Wake),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct BbPostScope {
    owner: BbSleepRequest,
    gate: HardwareMutationGate,
}

impl BbPostScope {
    pub(crate) fn new(owner: BbSleepRequest, gate: HardwareMutationGate) -> Self {
        Self { owner, gate }
    }

    fn admits(&self, action: Action) -> bool {
        let state = self.owner.state();
        match action {
            Action::Sleep if state == BbSleepState::Terminal => false,
            Action::Wake if state != BbSleepState::ConfirmedOff => false,
            _ => self.gate.is_open(),
        }
    }
}

// Private fields and a private type: a remote header cannot mint this marker.
#[derive(Clone)]
struct ScopedPost {
    scope: BbPostScope,
    action: Action,
}

fn mark(scope: Option<&BbPostScope>, req: &mut Request) {
    req.extensions_mut().remove::<ScopedPost>();
    if let Some((scope, action)) = scope.zip(Action::requested(req.method(), req.uri())) {
        if scope.admits(action) {
            req.extensions_mut().insert(ScopedPost {
                scope: scope.clone(),
                action,
            });
        }
    }
}

/// The authorization owner can use this solely at the observer method gate.
/// All ordinary write authentication, release checks and disclosure stay in
/// their established layers. Revalidate the route and owner at each use.
pub(crate) fn request_is_scoped(req: &Request) -> bool {
    let Some(proof) = req.extensions().get::<ScopedPost>() else {
        return false;
    };
    Action::requested(req.method(), req.uri()) == Some(proof.action)
        && proof.scope.admits(proof.action)
}

pub(crate) async fn before_auth(
    State(scope): State<Option<BbPostScope>>,
    mut req: Request,
    next: Next,
) -> Response {
    mark(scope.as_ref(), &mut req);
    next.run(req).await
}

pub(crate) async fn after_auth(
    State(scope): State<Option<BbPostScope>>,
    req: Request,
    next: Next,
) -> Response {
    if scope.is_some()
        && Action::requested(req.method(), req.uri()).is_some()
        && !request_is_scoped(&req)
    {
        return (
            StatusCode::CONFLICT,
            axum::Json(serde_json::json!({
                "status": "owner_unavailable", "sleep_ok": false, "resumed": false,
            })),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_thermal::curtailment::bb_sleep::BbSleepOwner;

    fn request(method: Method, path: &str) -> Request {
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn b3_bb_outer_scope_does_not_dispatch_past_an_authorization_refusal() {
        use axum::{middleware, routing::post, Router};
        use tower::ServiceExt;
        let (_owner, channel) = BbSleepOwner::new();
        let scope = Some(BbPostScope::new(channel, HardwareMutationGate::new_open()));
        async fn never_dispatch() -> StatusCode {
            panic!("denied request reached an action");
        }
        let sleep_path = "/api/action/sleep";
        let app = Router::new()
            .route(sleep_path, post(never_dispatch))
            .layer(middleware::from_fn_with_state(scope.clone(), after_auth))
            .layer(middleware::from_fn(
                |req: Request, _next: Next| async move {
                    assert!(request_is_scoped(&req));
                    assert_eq!(req.method(), Method::POST);
                    assert_eq!(req.uri().path(), "/api/action/sleep");
                    StatusCode::UNAUTHORIZED
                },
            ))
            .layer(middleware::from_fn_with_state(scope, before_auth));
        let response = app
            .oneshot(request(Method::POST, "/api/action/sleep"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn b3_bb_outer_scope_requires_exact_generation_method_route_and_confirmed_cut_for_wake() {
        let (mut owner, channel) = BbSleepOwner::new();
        let gate = HardwareMutationGate::new_open();
        let scope = BbPostScope::new(channel.clone(), gate.clone());
        for (method, path) in [
            (Method::GET, "/api/action/sleep"),
            (Method::PUT, "/api/action/sleep"),
            (Method::POST, "/api/action/sleep/"),
            (Method::POST, "/api/action/sleep?mode=force"),
            (Method::POST, "/api/action/%73leep"),
            (Method::POST, "/api/action/wake"),
            (Method::POST, "/api/action/reboot"),
            (Method::POST, "/api/fan"),
            (Method::POST, "/api/pools"),
        ] {
            let mut req = request(method, path);
            mark(Some(&scope), &mut req);
            assert!(!request_is_scoped(&req), "{path}");
        }
        let mut sleep = request(Method::POST, "/api/action/sleep");
        sleep
            .headers_mut()
            .insert("x-bb-cutoff", "true".parse().unwrap());
        mark(None, &mut sleep);
        assert!(!request_is_scoped(&sleep));
        mark(
            Some(&BbPostScope::new(
                channel.clone(),
                HardwareMutationGate::new_closed(),
            )),
            &mut sleep,
        );
        assert!(!request_is_scoped(&sleep));
        mark(Some(&scope), &mut sleep);
        assert!(request_is_scoped(&sleep));
        *sleep.uri_mut() = "/api/pools".parse().unwrap();
        assert!(!request_is_scoped(&sleep));
        channel.request();
        owner
            .service_cut(std::time::Instant::now(), || Ok::<(), ()>(()))
            .unwrap();
        let mut wake = request(Method::POST, "/api/action/wake");
        mark(Some(&scope), &mut wake);
        assert!(request_is_scoped(&wake));
        owner.terminal_signal().revoke();
        assert!(!request_is_scoped(&wake));
        *sleep.uri_mut() = "/api/action/sleep".parse().unwrap();
        mark(Some(&scope), &mut sleep);
        assert!(!request_is_scoped(&sleep));
    }
}
