use std::{net::SocketAddr, path::PathBuf, sync::{Arc, RwLock}, time::Duration};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get_service,
    Router,
};
use futures_util::TryStreamExt;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::from_reader;
use tokio::time;
use tower_http::services::ServeDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    host: String,
    port: i64,
    size_limit: i64,
    white_list: Vec<String>,
    black_list: Vec<String>,
    allow_proxy_all: bool,
    other_white_list: Vec<String>,
    other_black_list: Vec<String>,
}

#[derive(Clone)]
struct AppState {
    client: Client,
    config: Arc<RwLock<Config>>, 
    exps: Vec<Regex>,
}

#[tokio::main]
async fn main() {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(90))
        .timeout(Duration::from_secs(300))
        .build()
        .unwrap();

    let mut cfg = load_config_sync().unwrap_or_default();
    if cfg.port == 0 { cfg.port = 8080; }
    if cfg.size_limit <= 0 { cfg.size_limit = 1024 * 1024 * 1024 * 10; }
    if cfg.host.is_empty() { cfg.host = "0.0.0.0".to_string(); }

    let config = Arc::new(RwLock::new(cfg));
    {
        let config_clone = config.clone();
        tokio::spawn(async move {
            loop {
                time::sleep(Duration::from_secs(600)).await;
                if let Some(new_cfg) = load_config_sync() {
                    let mut w = config_clone.write().unwrap();
                    *w = new_cfg;
                }
            }
        });
    }

    let exps = vec![
        Regex::new(r"^(?:https?://)?github\.com/([^/]+)/([^/]+)/(?:releases|archive)/.*$").unwrap(),
        Regex::new(r"^(?:https?://)?github\.com/([^/]+)/([^/]+)/(?:blob|raw)/.*$").unwrap(),
        Regex::new(r"^(?:https?://)?github\.com/([^/]+)/([^/]+)/(?:info|git-).*$").unwrap(),
        Regex::new(r"^(?:https?://)?raw\.github(?:usercontent|)\.com/([^/]+)/([^/]+)/.+?/.+$").unwrap(),
        Regex::new(r"^(?:https?://)?gist\.github\.com/([^/]+)/.+?/.+$").unwrap(),
    ];

    let state = AppState { client, config: config.clone(), exps };

    let static_dir = PathBuf::from("public");
    let static_service = get_service(ServeDir::new(static_dir));
    let app = Router::new()
        .route_service("/", static_service.clone())
        .route_service("/favicon.ico", static_service.clone())
        .route_service("/logo.png", static_service)
        .fallback(handler);

    let addr: SocketAddr = {
        let r = config.read().unwrap();
        format!("{}:{}", r.host, r.port).parse().unwrap()
    };
    println!("starting http server on http://{}:{}/", addr.ip(), addr.port());
    let app = app.with_state(state);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn handler(State(state): State<AppState>, req: Request<Body>) -> Response {
    let raw: String = {
        let path = req.uri().path();
        let mut s = path.trim_start_matches('/').to_string();
        while s.starts_with('/') { s = s.trim_start_matches('/').to_string(); }
        if let Some(q) = req.uri().query() { if !q.is_empty() { s.push('?'); s.push_str(q); } }
        if !s.starts_with("http") { s = format!("https://{}", s); }
        s
    };

    let cfg = state.config.read().unwrap().clone();
    let matches = check_url(&state.exps, &raw);
    if let Some(m) = matches {
        if !cfg.white_list.is_empty() && !check_list(&m, &cfg.white_list) {
            return (StatusCode::FORBIDDEN, "Forbidden by white list.").into_response();
        }
        if !cfg.black_list.is_empty() && check_list(&m, &cfg.black_list) {
            return (StatusCode::FORBIDDEN, "Forbidden by black list.").into_response();
        }
    } else {
        if !cfg.allow_proxy_all {
            return (StatusCode::FORBIDDEN, "Invalid input.").into_response();
        }
        if !cfg.other_white_list.is_empty() && !check_other_list(&raw, &cfg.other_white_list) {
            return (StatusCode::FORBIDDEN, "Forbidden by white list.").into_response();
        }
        if !cfg.other_black_list.is_empty() && check_other_list(&raw, &cfg.other_black_list) {
            return (StatusCode::FORBIDDEN, "Forbidden by black list.").into_response();
        }
    }

    let mut target = raw.clone();
    if state.exps[1].is_match(&target) { target = target.replacen("/blob/", "/raw/", 1); }
    proxy(&state, req, target).await
}

async fn proxy(state: &AppState, req: Request<Body>, mut u: String) -> Response {
    let mut req = req;
    loop {
        let method = req.method().clone();
        let mut rb = state.client.request(reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(), &u);
        for (k, v) in req.headers().iter() { rb = rb.header(k, v); }
        let mut headers = HeaderMap::new();
        for (k, v) in req.headers().iter() { headers.insert(k.clone(), v.clone()); }
        headers.remove(HeaderName::from_static("host"));
        let body_bytes = to_bytes(req.into_body(), usize::MAX).await.unwrap_or_else(|_| Bytes::new());
        let rb = rb.body(body_bytes);
        let resp = match rb.send().await {
            Ok(r) => r,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("server error {}", e)).into_response(),
        };

        if let Some(cl) = resp.headers().get("Content-Length") {
            if let Ok(s) = cl.to_str() {
                if let Ok(size) = s.parse::<i64>() {
                    let limit = state.config.read().unwrap().size_limit;
                    if size > limit { return (StatusCode::PAYLOAD_TOO_LARGE, "File too large.").into_response(); }
                }
            }
        }

        let mut out_headers = HeaderMap::new();
        for (k, v) in resp.headers().iter() { out_headers.insert(k.clone(), v.clone()); }
        out_headers.remove(HeaderName::from_static("content-security-policy"));
        out_headers.remove(HeaderName::from_static("referrer-policy"));
        out_headers.remove(HeaderName::from_static("strict-transport-security"));

        if let Some(loc) = resp.headers().get("Location").and_then(|v| v.to_str().ok()).map(|s| s.to_string()) {
            if check_url(&state.exps, &loc).is_some() {
                out_headers.insert(HeaderName::from_static("location"), HeaderValue::from_str(&format!("/{}", loc)).unwrap());
                let status = resp.status();
                let stream = resp.bytes_stream().map_err(|e| -> axum::BoxError { Box::new(e) });
                let body = Body::from_stream(stream);
                let mut builder = Response::builder().status(status);
                *builder.headers_mut().unwrap() = out_headers;
                return builder.body(body).unwrap();
            } else {
                u = loc;
                req = Request::builder().method(method.clone()).body(Body::empty()).unwrap();
                continue;
            }
        }

        let status = resp.status();
        let stream = resp.bytes_stream().map_err(|e| -> axum::BoxError { Box::new(e) });
        let body = Body::from_stream(stream);
        let mut builder = Response::builder().status(status);
        *builder.headers_mut().unwrap() = out_headers;
        return builder.body(body).unwrap();
    }
}

fn load_config_sync() -> Option<Config> {
    if let Ok(mut f) = std::fs::File::open("config.json") {
        let reader = std::io::BufReader::new(&mut f);
        if let Ok(cfg) = from_reader(reader) { return Some(cfg); }
    }
    None
}

fn check_url(exps: &[Regex], u: &str) -> Option<Vec<String>> {
    for exp in exps {
        if let Some(caps) = exp.captures(u) {
            let mut v = Vec::new();
            for i in 1..=caps.len()-1 { v.push(caps.get(i).map(|m| m.as_str().to_string()).unwrap_or_default()); }
            return Some(v);
        }
    }
    None
}

fn check_list(matches: &[String], list: &[String]) -> bool {
    for item in list {
        if matches.get(0).map(|m| m.starts_with(item)).unwrap_or(false) { return true; }
    }
    false
}

fn check_other_list(url: &str, list: &[String]) -> bool {
    for item in list { if url.contains(item) { return true; } }
    false
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 0,
            size_limit: 0,
            white_list: Vec::new(),
            black_list: Vec::new(),
            allow_proxy_all: false,
            other_white_list: Vec::new(),
            other_black_list: Vec::new(),
        }
    }
}