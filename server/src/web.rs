//! The two web services: one for agents, one for people.

use crate::rules::{self, Catalog};
use crate::store::{Filter, State as AlertState, Store};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_ALERTS: usize = 1_000;
const MAX_STATUS: usize = 64 * 1024;
const MIN_PASSWORD: usize = 12;
const COOKIE_NAME: &str = "edr_session";
/// Wrong passwords allowed in a row before everyone has to wait.
const TRIES: u32 = 5;
const WAIT: Duration = Duration::from_secs(60);

pub struct App {
    pub store: Store,
    /// The rules that came with PIDboss. Empty if this server leaves the rules
    /// to the machines.
    pub delivered: Catalog,
    /// Those and the uploaded ones.
    pub catalog: RwLock<Arc<Catalog>>,
    /// The rules as machines fetch them: a name and the content. Made anew
    /// after each change.
    pub bundle: Mutex<Option<Arc<(String, String)>>>,
    /// Proves that whoever sets the first password controls this server.
    pub setup_code: PathBuf,
    /// How agents reach us, and the certificate they should insist on.
    pub address: String,
    pub certificate: Vec<u8>,
    pub failures: Mutex<(u32, Option<Instant>)>,
    /// Wakes the machines' waiting questions when there is a new order.
    pub ordered: Notify,
}

impl App {
    pub fn catalog(&self) -> Arc<Catalog> {
        Arc::clone(&self.catalog.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Takes over what changed about the uploaded rules.
    pub fn reload_rules(&self) -> anyhow::Result<()> {
        if !self.delivered.rules.is_empty() {
            let all = self.delivered.with_own(&self.store.own_rules()?);
            *self.catalog.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(all);
        }
        self.forget_bundle();
        Ok(())
    }

    pub fn bundle(&self) -> anyhow::Result<Arc<(String, String)>> {
        let mut kept = self.bundle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(bundle) = &*kept {
            return Ok(Arc::clone(bundle));
        }
        let bundle = Arc::new(self.catalog().bundle(&self.store.settings()?)?);
        *kept = Some(Arc::clone(&bundle));
        Ok(bundle)
    }

    pub fn forget_bundle(&self) {
        *self.bundle.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The machine a request comes from, if it has a valid key.
    pub fn machine(&self, headers: &HeaderMap) -> anyhow::Result<Option<i64>> {
        let key = headers.get(AUTHORIZATION).and_then(|h| h.to_str().ok()?.strip_prefix("Bearer "));
        key.map_or(Ok(None), |key| self.store.machine_by_key(key))
    }
}

pub type Shared = State<Arc<App>>;

/// Any unexpected failure: logged here, not described to the caller.
pub struct Failure(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(e: E) -> Self {
        Failure(e.into())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        eprintln!("error: {:#}", self.0);
        refuse(StatusCode::INTERNAL_SERVER_ERROR, "The server had a problem. Its log says more.")
    }
}

pub type Answer = Result<Response, Failure>;

pub fn refuse(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({ "error": message }))).into_response()
}

pub fn ok(value: Value) -> Answer {
    Ok(Json(value).into_response())
}

// --- agents

pub fn agents(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/report", post(report))
        .route("/v1/policy", get(policy))
        .route("/v1/rules", get(bundle))
        .merge(crate::actions::agent_routes())
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

#[derive(Deserialize)]
struct Enroll {
    token: String,
    name: String,
}

async fn enroll(State(app): Shared, Json(e): Json<Enroll>) -> Answer {
    let name: String = e.name.chars().filter(|c| !c.is_control()).take(64).collect();
    match app.store.enroll(&e.token, if name.is_empty() { "unnamed" } else { &name })? {
        Some(key) => ok(json!({ "key": key })),
        None => Ok(refuse(StatusCode::FORBIDDEN, "This code was used already or has expired.")),
    }
}

#[derive(Deserialize)]
struct Report {
    /// Which part of PIDboss speaks. Older sensors do not say.
    #[serde(default)]
    from: String,
    batch: String,
    alerts: Vec<Value>,
    status: Value,
    /// The processes around the alerts. Older sensors do not send them.
    #[serde(default)]
    stories: Vec<Value>,
}

pub const STRANGER: &str = "This machine is not enrolled.";

async fn report(State(app): Shared, headers: HeaderMap, Json(mut r): Json<Report>) -> Answer {
    let Some(machine) = app.machine(&headers)? else {
        return Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER));
    };
    let fits = r.alerts.len() <= MAX_ALERTS && r.batch.len() <= 64 && r.status.to_string().len() <= MAX_STATUS;
    if !fits {
        return Ok(refuse(StatusCode::PAYLOAD_TOO_LARGE, "The report is too large."));
    }
    let tuning = app.store.tuning(&app.catalog(), &app.store.settings()?, machine)?;
    if matches!(r.from.as_str(), "guard" | "check") {
        app.store.report_from_guard(machine, &r.batch, &mut r.alerts, &tuning)?;
        return ok(json!({}));
    }
    app.store.report(machine, &r.batch, &mut r.alerts, &r.status, &tuning)?;
    app.store.keep_stories(machine, &r.stories)?;
    if app.catalog().rules.is_empty() {
        return ok(json!({}));
    }
    ok(json!({ "policy": rules::policy(&app.bundle()?.0, tuning)?.version }))
}

/// What a machine should do. It asks when a report's answer names a version
/// that it does not have yet.
async fn policy(State(app): Shared, headers: HeaderMap) -> Answer {
    let Some(machine) = app.machine(&headers)? else {
        return Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER));
    };
    let tuning = app.store.tuning(&app.catalog(), &app.store.settings()?, machine)?;
    ok(json!(rules::policy(&app.bundle()?.0, tuning)?))
}

async fn bundle(State(app): Shared, headers: HeaderMap) -> Answer {
    if app.machine(&headers)?.is_none() {
        return Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER));
    }
    Ok(([(CONTENT_TYPE, "application/json")], app.bundle()?.1.clone()).into_response())
}

// --- people

pub fn portal(app: Arc<App>) -> Router {
    let private = Router::new()
        .route("/api/overview", get(overview))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{id}", get(investigate).post(update_alert))
        .route("/api/enrollment", post(new_enrollment))
        .route("/api/machines/{id}/remove", post(remove_machine))
        .route("/api/alerts/{id}/similar", get(similar))
        .route("/api/logout", post(logout))
        .merge(crate::admin::routes())
        .merge(crate::actions::routes())
        .merge(crate::own::routes())
        .merge(crate::maker::routes())
        .layer(middleware::from_fn_with_state(app.clone(), signed_in));
    Router::new()
        .route("/", get(|| page("text/html; charset=utf-8", include_str!("../web/index.html"))))
        .route("/app.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/app.js"))))
        .route("/alert.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/alert.js"))))
        .route("/windows.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/windows.js"))))
        .route("/remote.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/remote.js"))))
        .route("/own.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/own.js"))))
        .route("/maker.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/maker.js"))))
        .route("/matrix.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/matrix.js"))))
        .route("/rules.js", get(|| page("text/javascript; charset=utf-8", include_str!("../web/rules.js"))))
        .route("/style.css", get(|| page("text/css; charset=utf-8", include_str!("../web/style.css"))))
        .route("/api/state", get(state))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .merge(private)
        // Enough for a decision about every rule at once.
        .layer(DefaultBodyLimit::max(512 * 1024))
        .layer(middleware::from_fn(guard))
        .with_state(app)
}

async fn page(kind: &'static str, body: &'static str) -> impl IntoResponse {
    ([(CONTENT_TYPE, kind)], body)
}

/// Alerts quote text that attackers chose. The page never treats it as HTML,
/// and this policy makes the browser refuse to run it even if we slip up.
async fn guard(request: Request, next: Next) -> Response {
    // Other sites can make a browser send a request here, but cannot add this
    // header to it.
    let from_page = request.headers().contains_key("x-edr");
    let mut response = if request.method() == Method::POST && !from_page {
        refuse(StatusCode::FORBIDDEN, "This request did not come from the portal.")
    } else {
        next.run(request).await
    };
    let policy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                  img-src data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
    for (name, value) in [
        (CONTENT_SECURITY_POLICY, policy),
        (HeaderName::from_static("x-content-type-options"), "nosniff"),
        (HeaderName::from_static("referrer-policy"), "no-referrer"),
        (CACHE_CONTROL, "no-store"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

fn session(headers: &HeaderMap) -> Option<&str> {
    let cookies = headers.get(COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|c| c.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
}

fn is_signed_in(app: &App, headers: &HeaderMap) -> anyhow::Result<bool> {
    session(headers).map_or(Ok(false), |token| app.store.session_valid(token))
}

async fn signed_in(State(app): Shared, request: Request, next: Next) -> Answer {
    if is_signed_in(&app, request.headers())? {
        Ok(next.run(request).await)
    } else {
        Ok(refuse(StatusCode::UNAUTHORIZED, "Sign in first."))
    }
}

async fn state(State(app): Shared, headers: HeaderMap) -> Answer {
    ok(json!({ "setup": !app.store.has_password()?, "signed_in": is_signed_in(&app, &headers)? }))
}

fn welcome(app: &App) -> Answer {
    let cookie = format!("{COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/", app.store.start_session()?);
    Ok(([(SET_COOKIE, cookie)], Json(json!({}))).into_response())
}

/// `None` if the caller may try, otherwise how long to wait.
fn must_wait(app: &App) -> Option<Duration> {
    let failures = app.failures.lock().unwrap_or_else(|e| e.into_inner());
    let since = failures.1?.elapsed();
    (failures.0 >= TRIES && since < WAIT).then(|| WAIT - since)
}

fn count_try(app: &App, right: bool) {
    let mut failures = app.failures.lock().unwrap_or_else(|e| e.into_inner());
    *failures = if right { (0, None) } else { (failures.0 + 1, Some(Instant::now())) };
}

fn wait_message(wait: Duration) -> Response {
    let message = format!("Too many wrong tries. Wait {} seconds.", wait.as_secs() + 1);
    refuse(StatusCode::TOO_MANY_REQUESTS, &message)
}

#[derive(Deserialize)]
struct Setup {
    code: String,
    password: String,
}

async fn setup(State(app): Shared, Json(s): Json<Setup>) -> Answer {
    if app.store.has_password()? {
        return Ok(refuse(StatusCode::CONFLICT, "A password is already set."));
    }
    if let Some(wait) = must_wait(&app) {
        return Ok(wait_message(wait));
    }
    let expected = std::fs::read_to_string(&app.setup_code)?;
    let right = s.code.trim() == expected.trim();
    count_try(&app, right);
    if !right {
        return Ok(refuse(StatusCode::FORBIDDEN, "The setup code is wrong."));
    }
    if s.password.chars().count() < MIN_PASSWORD {
        let message = format!("Use at least {MIN_PASSWORD} characters.");
        return Ok(refuse(StatusCode::BAD_REQUEST, &message));
    }
    let worker = app.clone();
    tokio::task::spawn_blocking(move || worker.store.set_password(&s.password)).await??;
    std::fs::remove_file(&app.setup_code)?;
    welcome(&app)
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

async fn login(State(app): Shared, Json(l): Json<Login>) -> Answer {
    if let Some(wait) = must_wait(&app) {
        return Ok(wait_message(wait));
    }
    let worker = app.clone();
    let right = tokio::task::spawn_blocking(move || worker.store.check_password(&l.password)).await??;
    count_try(&app, right);
    if right {
        welcome(&app)
    } else {
        Ok(refuse(StatusCode::FORBIDDEN, "Wrong password."))
    }
}

async fn logout(State(app): Shared, headers: HeaderMap) -> Answer {
    if let Some(token) = session(&headers) {
        app.store.end_session(token)?;
    }
    ok(json!({}))
}

async fn overview(State(app): Shared) -> Answer {
    let (levels, incidents) = app.store.open_counts()?;
    let settings = app.store.settings()?;
    let mut machines = Vec::new();
    for m in app.store.machines()? {
        let mut machine = json!(m);
        // Whether it follows the latest decisions about rules.
        if !app.catalog().rules.is_empty() {
            let tuning = app.store.tuning(&app.catalog(), &settings, m.id)?;
            let latest = rules::policy(&app.bundle()?.0, tuning)?.version;
            machine["current"] = json!(m.status["policy"] == latest);
        }
        machines.push(machine);
    }
    ok(json!({
        "now": crate::store::now(),
        "machines": machines,
        "levels": levels,
        "incidents": incidents,
    }))
}

async fn alerts(State(app): Shared, Query(filter): Query<Filter>) -> Answer {
    ok(serde_json::to_value(app.store.alerts(&filter)?)?)
}

#[derive(Deserialize)]
struct Update {
    state: AlertState,
    note: String,
    /// Also those of the same rule and program that are in the same state.
    #[serde(default)]
    similar: bool,
}

async fn update_alert(State(app): Shared, Path(id): Path<i64>, Json(u): Json<Update>) -> Answer {
    let note: String = u.note.chars().take(2_000).collect();
    if u.state == AlertState::Quiet {
        return Ok(refuse(StatusCode::BAD_REQUEST, "Only a rule on trial can do that."));
    }
    let changed = match u.similar {
        true => app.store.update_similar(id, u.state, &note)?,
        false => usize::from(app.store.update_alert(id, u.state, &note)?),
    };
    if changed > 0 {
        ok(json!({ "changed": changed }))
    } else {
        Ok(refuse(StatusCode::NOT_FOUND, "There is no such alert."))
    }
}

/// Everything the page about one alert shows.
async fn investigate(State(app): Shared, Path(id): Path<i64>) -> Answer {
    let Some(alert) = app.store.alert(id)? else {
        return Ok(refuse(StatusCode::NOT_FOUND, "There is no such alert."));
    };
    let tree = alert.body["tree"].as_str().unwrap_or("").to_string();
    let (mut related, mut story) = (Vec::new(), Value::Null);
    if !tree.is_empty() {
        let filter = Filter { machine: Some(alert.machine_id), tree: Some(tree.clone()), ..Default::default() };
        related = app.store.alerts(&filter)?;
        related.retain(|a| a.id != id);
        story = app.store.story(alert.machine_id, &tree)?;
    }
    let rule_id = alert.body["rule_id"].as_str().unwrap_or("");
    let rule = app.catalog().rules.get(rule_id).map(|r| {
        let mut about = rules::describe(&r.text);
        about["category"] = json!(r.category);
        about
    });
    let machine = app.store.machines()?.into_iter().find(|m| m.id == alert.machine_id);
    ok(json!({
        "now": crate::store::now(),
        "seen": app.store.seen(id)?,
        "similar": app.store.similar(id)?,
        "actions": app.store.actions(&crate::actions::Which { machine: Some(alert.machine_id), before: None })?,
        // Missing once the machine is removed, and with it any chance to act.
        "machine": machine,
        "alert": alert,
        "related": related,
        "story": story,
        "rule": rule,
    }))
}

async fn similar(State(app): Shared, Path(id): Path<i64>) -> Answer {
    ok(json!({ "count": app.store.similar(id)? }))
}

/// One text that tells a new machine where we are, how to recognise us, and
/// that it may join.
async fn new_enrollment(State(app): Shared) -> Answer {
    let code = json!({
        "address": app.address,
        "certificate": BASE64_URL_SAFE_NO_PAD.encode(&app.certificate),
        "token": app.store.new_enrollment()?,
    });
    ok(json!({ "code": BASE64_URL_SAFE_NO_PAD.encode(code.to_string()) }))
}

async fn remove_machine(State(app): Shared, Path(id): Path<i64>) -> Answer {
    if app.store.remove_machine(id)? {
        ok(json!({}))
    } else {
        Ok(refuse(StatusCode::NOT_FOUND, "There is no such machine."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tower::ServiceExt;

    const PASSWORD: &str = "only used in this test";

    fn app() -> Arc<App> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let setup_code = std::env::temp_dir().join(format!("edr-test-{}-{n}", std::process::id()));
        std::fs::write(&setup_code, "the-code\n").unwrap();
        let app = Arc::new(App {
            store: Store::in_memory(),
            delivered: crate::rules::tests::small_catalog(),
            catalog: Default::default(),
            bundle: Default::default(),
            setup_code,
            address: "127.0.0.1:1".into(),
            certificate: vec![1, 2, 3],
            failures: Default::default(),
            ordered: Default::default(),
        });
        app.reload_rules().unwrap();
        app
    }

    struct Reply {
        code: u16,
        cookie: Option<String>,
        body: Value,
    }

    async fn call(router: Router, path: &str, body: Option<Value>, headers: &[(&str, &str)]) -> Reply {
        let mut request = Request::builder().uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = match body {
            Some(body) => request
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        let response = router.oneshot(request.unwrap()).await.unwrap();
        let code = response.status().as_u16();
        let cookie = response.headers().get(SET_COOKIE).map(|c| {
            let c = c.to_str().unwrap();
            assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict"));
            c.split(';').next().unwrap().to_string()
        });
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Reply { code, cookie, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null) }
    }

    async fn sign_up(app: &Arc<App>) -> String {
        let body = json!({"code": "the-code", "password": PASSWORD});
        call(portal(app.clone()), "/api/setup", Some(body), &[("x-edr", "1")]).await.cookie.unwrap()
    }

    #[tokio::test]
    async fn first_password_needs_the_code_and_is_set_once() {
        let app = app();
        let attempt = |code: &str, password: &str| {
            let body = json!({"code": code, "password": password});
            call(portal(app.clone()), "/api/setup", Some(body), &[("x-edr", "1")])
        };
        assert_eq!(attempt("wrong", PASSWORD).await.code, 403);
        assert_eq!(attempt("the-code", "short").await.code, 400);
        assert!(attempt("the-code", PASSWORD).await.cookie.is_some());
        assert_eq!(attempt("the-code", PASSWORD).await.code, 409);
        assert!(!app.setup_code.exists());
    }

    #[tokio::test]
    async fn everything_private_needs_a_session() {
        let app = app();
        for (path, body) in [
            ("/api/overview", None),
            ("/api/alerts", None),
            ("/api/alerts/1", Some(json!({"state": "open", "note": ""}))),
            ("/api/enrollment", Some(json!({}))),
            ("/api/machines/1/remove", Some(json!({}))),
            ("/api/alerts/1/similar", None),
            ("/api/rules", None),
            ("/api/rules", Some(json!({"rules": [], "note": ""}))),
            ("/api/rules/x", None),
            ("/api/attack", None),
            ("/api/exceptions", None),
            ("/api/exceptions", Some(json!({"when": []}))),
            ("/api/exceptions/preview", Some(json!({"when": []}))),
            ("/api/exceptions/1/remove", Some(json!({}))),
            ("/api/dismissed", None),
            ("/api/suggestions", None),
            ("/api/changes", None),
            ("/api/changes/1/undo", Some(json!({}))),
            ("/api/own", Some(json!({"files": []}))),
            ("/api/own/check", Some(json!({"files": []}))),
            ("/api/own/x/remove", Some(json!({}))),
            ("/api/actions", None),
            ("/api/actions", Some(json!({"machine": 1, "kind": "command", "target": {"line": "ps"}}))),
            ("/api/actions/1", None),
        ] {
            let forged = [("x-edr", "1"), ("cookie", "edr_session=guess")];
            assert_eq!(call(portal(app.clone()), path, body, &forged).await.code, 401, "{path}");
        }
        let cookie = sign_up(&app).await;
        assert_eq!(call(portal(app.clone()), "/api/overview", None, &[("cookie", &cookie)]).await.code, 200);
        // Another site can send the cookie but not our header.
        let reply = call(portal(app.clone()), "/api/enrollment", Some(json!({})), &[("cookie", &cookie)]).await;
        assert_eq!(reply.code, 403);
        let both = [("cookie", cookie.as_str()), ("x-edr", "1")];
        assert_eq!(call(portal(app.clone()), "/api/logout", Some(json!({})), &both).await.code, 200);
        assert_eq!(call(portal(app), "/api/overview", None, &[("cookie", &cookie)]).await.code, 401);
    }

    #[tokio::test]
    async fn guessing_the_password_is_slowed_down() {
        let app = app();
        sign_up(&app).await;
        let attempt = |password: &str| {
            let body = json!({ "password": password });
            call(portal(app.clone()), "/api/login", Some(body), &[("x-edr", "1")])
        };
        assert_eq!(attempt(PASSWORD).await.code, 200);
        for _ in 0..TRIES {
            assert_eq!(attempt("wrong").await.code, 403);
        }
        assert_eq!(attempt(PASSWORD).await.code, 429, "even the right one has to wait");
    }

    #[tokio::test]
    async fn machine_joins_and_its_alert_reaches_the_portal() {
        let app = app();
        let cookie = sign_up(&app).await;
        let both = [("cookie", cookie.as_str()), ("x-edr", "1")];
        let reply = call(portal(app.clone()), "/api/enrollment", Some(json!({})), &both).await;
        let code = BASE64_URL_SAFE_NO_PAD.decode(reply.body["code"].as_str().unwrap()).unwrap();
        let code: Value = serde_json::from_slice(&code).unwrap();
        assert_eq!(code["address"], "127.0.0.1:1");

        let join = json!({"token": code["token"], "name": "pc\n1"});
        let key = call(agents(app.clone()), "/v1/enroll", Some(join.clone()), &[]).await.body["key"].clone();
        assert_eq!(call(agents(app.clone()), "/v1/enroll", Some(join), &[]).await.code, 403);

        let title = "<img src=x onerror=alert(1)>";
        let report = json!({"batch": "b", "status": {}, "alerts": [{"title": title, "level": "high"}]});
        let bearer = format!("Bearer {}", key.as_str().unwrap());
        for (key, code) in [("Bearer guess", 401), ("", 401), (bearer.as_str(), 200)] {
            let reply = call(agents(app.clone()), "/v1/report", Some(report.clone()), &[("authorization", key)]).await;
            assert_eq!(reply.code, code);
        }
        let alerts = call(portal(app.clone()), "/api/alerts?state=open&level=3", None, &both).await.body;
        assert_eq!((&alerts[0]["body"]["title"], &alerts[0]["machine"]), (&json!(title), &json!("pc1")));
        // The agents' address never serves the portal.
        assert_eq!(call(agents(app), "/api/alerts", None, &both).await.code, 404);
    }

    #[tokio::test]
    async fn portal_decides_which_rules_a_machine_runs() {
        let app = app();
        let cookie = sign_up(&app).await;
        let both = [("cookie", cookie.as_str()), ("x-edr", "1")];
        let token = app.store.new_enrollment().unwrap();
        let bearer = format!("Bearer {}", app.store.enroll(&token, "pc").unwrap().unwrap());
        let machine = [("authorization", bearer.as_str())];
        for path in ["/v1/policy", "/v1/rules"] {
            assert_eq!(call(agents(app.clone()), path, None, &[]).await.code, 401, "{path}");
        }
        let report = json!({"batch": "", "alerts": [], "status": {}});
        let version = || async {
            call(agents(app.clone()), "/v1/report", Some(report.clone()), &machine).await.body["policy"].clone()
        };
        let before = version().await;
        assert_eq!(version().await, before);

        let decision = json!({"rules": ["trial"], "mode": "quiet", "note": "try it"});
        assert_eq!(call(portal(app.clone()), "/api/rules", Some(decision), &both).await.code, 200);
        let policy = call(agents(app.clone()), "/v1/policy", None, &machine).await.body;
        assert_ne!(policy["version"], before);
        assert_eq!((&policy["version"], &policy["tuning"]["quiet"]), (&version().await, &json!(["trial"])));
        let bundle = call(agents(app.clone()), "/v1/rules", None, &machine).await.body;
        assert_eq!((&bundle["bundle"], bundle["rules"].as_array().unwrap().len()), (&policy["bundle"], 2));

        // A level alone leaves the rules, which are large, as they are.
        let level = json!({"rules": ["trial"], "level": "low", "note": ""});
        call(portal(app.clone()), "/api/rules", Some(level), &both).await;
        let after = call(agents(app.clone()), "/v1/policy", None, &machine).await.body;
        assert_eq!((&after["bundle"], &after["tuning"]["levels"]["trial"]), (&policy["bundle"], &json!("low")));
        let rule = call(portal(app.clone()), "/api/rules/trial", None, &both).await.body;
        assert_eq!((&rule["mode"], &rule["level"], &rule["chosen_level"]), (&json!("quiet"), &json!("medium"), &json!("low")));
        assert_eq!((&rule["description"], rule["changes"].as_array().unwrap().len()), (&json!("Words"), 2));

        let when = json!([{"field": "command", "how": "contains", "value": "x"}]);
        let add = |body: Value| call(portal(app.clone()), "/api/exceptions", Some(body), &both);
        assert_eq!(add(json!({"rule": "live", "when": when})).await.code, 400, "needs a reason");
        assert_eq!(add(json!({"when": when, "reason": "r"})).await.code, 400, "too broad");
        assert_eq!(add(json!({"rule": "live", "when": when, "reason": "r"})).await.code, 200);
        let policy = call(agents(app.clone()), "/v1/policy", None, &machine).await.body;
        assert_eq!(policy["tuning"]["exceptions"][0]["rule"], "live");
        let list = call(portal(app.clone()), "/api/exceptions", None, &both).await.body;
        assert_eq!((list["own"].as_array().unwrap().len(), &list["delivered"][0]["reason"]), (1, &json!("known")));
        assert_eq!(list["own"][0]["risks"].as_array().unwrap().len(), 1);

        // Changing one keeps its end, unless told otherwise.
        let expires = || async {
            let list = call(portal(app.clone()), "/api/exceptions", None, &both).await.body;
            (list["own"].as_array().unwrap().len(), list["own"][0]["expires"].clone(), list["own"][0]["id"].clone())
        };
        let change = |id: &Value, more: Value| {
            let mut body = json!({"rule": "live", "when": when, "reason": "r", "replaces": id});
            body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            add(body)
        };
        let (_, never, id) = expires().await;
        assert_eq!((never, change(&id, json!({"days": 7})).await.code), (Value::Null, 200));
        let (count, week, id) = expires().await;
        assert!(count == 1 && week.is_i64());
        assert_eq!(change(&id, json!({"same_end": true})).await.code, 200);
        assert_eq!(change(&id, json!({})).await.code, 404, "it was replaced");
        assert_eq!(expires().await.1, week);
    }

    #[tokio::test]
    async fn uploaded_rules_reach_machines_and_can_be_taken_back() {
        let app = app();
        let cookie = sign_up(&app).await;
        let both = [("cookie", cookie.as_str()), ("x-edr", "1")];
        let send = |path: &'static str, body: Value| call(portal(app.clone()), path, Some(body), &both);
        let text = "title: Mine\nid: mine\nlevel: high\nlogsource: {category: process_creation}\n\
                    tags: [attack.t1562.001]\n\
                    detection: {s: {Image: y}, condition: s}\n---\ntitle: Broken\n";
        let files = json!([{ "name": "my.yml", "text": text }]);
        let found = send("/api/own/check", json!({ "files": files })).await.body;
        assert!(found["rules"][0]["problem"].is_null() && found["rules"][1]["problem"].is_string(), "{found}");
        assert_eq!(app.catalog().rules.len(), app.delivered.rules.len(), "looking changes nothing");

        let reply = send("/api/own", json!({ "files": files, "note": "for us" })).await;
        assert_eq!((reply.code, &reply.body["added"]), (200, &json!(1)));
        let rule = call(portal(app.clone()), "/api/rules/mine", None, &both).await.body;
        assert_eq!((&rule["source"], &rule["mode"]), (&json!("Your own"), &json!("quiet")), "only watching at first");
        assert_eq!(rule["techniques"], json!(["T1685"]), "the matrix has a place for it");
        assert!(app.bundle().unwrap().1.contains("Mine"));
        assert_eq!(send("/api/own", json!({ "files": files })).await.code, 400, "nothing new in it");
        // The history shows it without the whole text, and can undo it.
        let changes = call(portal(app.clone()), "/api/changes", None, &both).await.body;
        assert_eq!((&changes[0]["kind"], &changes[0]["count"]), (&json!("own"), &json!(1)));
        assert!(changes[0]["after"][0]["text"].is_null() && changes[0]["after"][0]["title"] == "Mine");

        assert_eq!(send("/api/own/live/remove", json!({})).await.code, 404, "not uploaded");
        assert_eq!(send("/api/own/mine/remove", json!({})).await.code, 200);
        assert!(!app.bundle().unwrap().1.contains("Mine"));
        let changes = call(portal(app.clone()), "/api/changes", None, &both).await.body;
        assert_eq!(changes[0]["count"], 1, "a removal is shown, too");
        let undo = format!("/api/changes/{}/undo", changes[0]["id"]);
        assert_eq!(call(portal(app.clone()), &undo, Some(json!({})), &both).await.code, 200);
        assert!(app.bundle().unwrap().1.contains("Mine"));
    }

    #[tokio::test]
    async fn commands_are_checked_and_run_once() {
        let app = app();
        let cookie = sign_up(&app).await;
        let both = [("cookie", cookie.as_str()), ("x-edr", "1")];
        let token = app.store.new_enrollment().unwrap();
        let key = app.store.enroll(&token, "pc").unwrap().unwrap();
        let machine = app.store.machine_by_key(&key).unwrap().unwrap();
        let bearer = format!("Bearer {key}");
        let sensor = [("authorization", bearer.as_str())];
        let type_in = |line: &str| {
            let body = json!({ "machine": machine, "kind": "command", "target": { "line": line } });
            call(portal(app.clone()), "/api/actions", Some(body), &both)
        };
        assert_eq!(type_in("format c:").await.code, 400);
        let refused = type_in("run whoami").await;
        assert!(refused.code == 409 && refused.body["error"].as_str().unwrap().contains("edr remote allow"));
        let block = json!({ "machine": machine, "kind": "block", "target": { "path": "C:\\a\\b.exe" } });
        assert_eq!(call(portal(app.clone()), "/api/actions", Some(block), &both).await.code, 409, "no driver");

        let id = type_in("ps").await.body["id"].as_i64().unwrap();
        let orders = call(agents(app.clone()), "/v1/actions", None, &sensor).await.body;
        assert_eq!(orders["actions"][0]["target"]["line"], "ps");
        let (theirs, ours) = (format!("/v1/actions/{id}"), format!("/api/actions/{id}"));
        let answer = json!({ "ok": true, "text": "Done.", "output": "lots of text" });
        assert_eq!(call(agents(app.clone()), &theirs, Some(answer), &sensor).await.code, 200);
        let list = call(portal(app.clone()), "/api/actions", None, &both).await.body;
        assert!(list[0]["result"]["output"].is_null() && list[0]["result"]["text"] == "Done.", "the list stays small");
        assert_eq!(call(portal(app.clone()), &ours, None, &both).await.body["result"]["output"], "lots of text");
        assert_eq!(call(portal(app.clone()), "/api/actions/99", None, &both).await.code, 404);

        let status = json!({ "batch": "s", "alerts": [], "status": { "remote_run": true, "kernel": { "programs": 0 } } });
        call(agents(app.clone()), "/v1/report", Some(status), &sensor).await;
        assert_eq!(type_in("run whoami").await.code, 200);
    }

    #[tokio::test]
    async fn browser_is_told_to_run_only_our_script() {
        let response = portal(app())
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let policy = response.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
        assert!(policy.starts_with("default-src 'none'; script-src 'self';") && !policy.contains("unsafe"));
        let script = concat!(
            include_str!("../web/app.js"), include_str!("../web/rules.js"), include_str!("../web/alert.js"),
            include_str!("../web/remote.js"), include_str!("../web/own.js"), include_str!("../web/matrix.js")
        );
        for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("] {
            assert!(!script.contains(sink), "{sink}");
        }
    }
}
