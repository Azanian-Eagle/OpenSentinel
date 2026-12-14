#![allow(clippy::collapsible_if)]

#[cfg(not(target_env = "msvc"))]
extern crate link_cplusplus;

mod dashboard;
mod ml;
mod security;
mod store;

use actix_cors::Cors;
use actix_files as fs;
use actix_web::http::header;
use actix_web::{middleware, web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ml::{evaluate_behaviour, BehaviouralFeatures, RiskTier};
use crate::security::{
    build_privacy_pass_header, derive_domain_key, extract_client_ip, format_rfc3339_utc,
    hash_client_ip_for_log, mint_challenge_token, parse_verifying_key_hex, validate_outbound_url,
    verify_admin_auth, verify_challenge_token, ChallengeClaims, JwtClaimsInput, KeyRing,
    SiteRegistry, TrustedProxyList,
};
use crate::store::{lock_recover, StateStore};

/// Prometheus latency histogram buckets (seconds).
const HISTOGRAM_BUCKETS_SECS: [f64; 9] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];

pub struct LatencyHistogram {
    buckets: [AtomicU64; 9],
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    pub fn observe(&self, dur: Duration) {
        let secs = dur.as_secs_f64();
        let micros = dur.as_micros().min(u64::MAX as u128) as u64;
        for (bucket, &le) in self.buckets.iter().zip(HISTOGRAM_BUCKETS_SECS.iter()) {
            if secs <= le {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn quantiles_ms(&self) -> (f64, f64, f64) {
        let total = self.count.load(Ordering::Relaxed);
        if total == 0 {
            return (0.0, 0.0, 0.0);
        }
        let estimate = |q: f64| -> f64 {
            let target = ((total as f64) * q).ceil() as u64;
            for (bucket, &le) in self.buckets.iter().zip(HISTOGRAM_BUCKETS_SECS.iter()) {
                if bucket.load(Ordering::Relaxed) >= target {
                    return le * 1000.0;
                }
            }
            1000.0
        };
        (estimate(0.50), estimate(0.95), estimate(0.99))
    }

    pub fn render_prometheus(&self, metric_name: &str) -> String {
        let mut out = format!("# TYPE {} histogram\n", metric_name);
        for (bucket, &le) in self.buckets.iter().zip(HISTOGRAM_BUCKETS_SECS.iter()) {
            out.push_str(&format!(
                "{}_bucket{{le=\"{}\"}} {}\n",
                metric_name,
                le,
                bucket.load(Ordering::Relaxed)
            ));
        }
        let total = self.count.load(Ordering::Relaxed);
        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        out.push_str(&format!("{}_bucket{{le=\"+Inf\"}} {}\n", metric_name, total));
        out.push_str(&format!("{}_sum {:.6}\n", metric_name, sum_secs));
        out.push_str(&format!("{}_count {}\n", metric_name, total));
        out
    }
}

#[derive(Default)]
pub struct AppMetrics {
    pub requests_total: AtomicU64,
    pub verify_requests_total: AtomicU64,
    pub federation_ingests_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub health_checks_total: AtomicU64,
    pub readiness_checks_total: AtomicU64,
    pub readiness_failed_total: AtomicU64,
    pub verify_failed_total: AtomicU64,
    pub verify_success_total: AtomicU64,
    pub risk_step_up_total: AtomicU64,
    pub risk_fallback_total: AtomicU64,
    pub risk_block_total: AtomicU64,
    pub token_replay_blocked_total: AtomicU64,
    pub shadow_evaluations_total: AtomicU64,
    pub shadow_agreements_total: AtomicU64,
    pub model_reloads_total: AtomicU64,
    pub verify_latency: LatencyHistogram,
    pub inference_latency: LatencyHistogram,
}

pub struct CachedAsset {
    pub body: String,
    pub etag: String,
}

pub struct AppState {
    pub store: StateStore,
    pub metrics: AppMetrics,
    pub trusted_peers: Mutex<HashMap<String, VerifyingKey>>,
    pub federation_enabled: bool,
    pub allow_insecure_peers: bool,
    pub http_client: Client,
    pub key_ring: KeyRing,
    pub site_registry: SiteRegistry,
    pub trusted_proxies: TrustedProxyList,
    pub payload_secret_key: [u8; 32],
    pub threat_intel_log_path: String,
    pub threat_intel_max_bytes: u64,
    pub rate_limit_max_requests: u32,
    pub rate_limit_window_ms: i64,
    pub base_pow_difficulty: usize,
    pub allow_legacy_stateless_verify: bool,
    pub admin_token: Option<String>,
    pub metrics_token: Option<String>,
    pub alert_webhook_url: Option<String>,
    pub alert_bot_surge_threshold: u64,
    pub last_webhook_alert_ms: AtomicU64,
    pub cached_sensor_js: Option<CachedAsset>,
    pub start_time: Instant,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ThreatIntelPayload {
    anonymized_signature: String,
    score: f64,
    timestamp: i64,
    source_node: String,
    signature: Option<String>,
    #[serde(default)]
    hop_count: u8,
}

#[derive(Deserialize, Debug)]
struct EncodedVerifyRequest {
    data: String,
    iv: String,
    #[serde(default)]
    challenge_id: Option<String>,
    #[serde(default)]
    sitekey: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
struct RawVerifyRequest {
    #[serde(default)]
    mouse_events: Vec<(f64, f64, f64)>,
    #[serde(default)]
    touch_events: Vec<(f64, f64, f64)>,
    #[serde(default)]
    scroll_events: Vec<(f64, f64)>,
    #[serde(default)]
    key_events: Vec<(String, f64)>,
    #[serde(default)]
    key_dwell_ms: Vec<f64>,
    #[serde(default)]
    trusted_event_count: usize,
    #[serde(default)]
    untrusted_event_count: usize,
    #[serde(default)]
    time_to_first_interaction_ms: f64,
    #[serde(default)]
    webdriver_detected: bool,
    #[serde(default)]
    has_touch_capability: bool,
    #[serde(default)]
    accessible_confirmed: bool,
    #[serde(default)]
    #[allow(dead_code)]
    user_agent: String,
    timestamp: i64,
    pow: Option<PoWData>,
    challenge_id: Option<String>,
    #[serde(default)]
    sitekey: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize, Debug)]
struct PoWData {
    prefix: String,
    nonce: u64,
    hash: String,
}

#[derive(Serialize)]
struct VerifyResponse {
    score: f64,
    passed: bool,
    risk_tier: RiskTier,
    recommended_difficulty: usize,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<&'static str>,
}

impl VerifyResponse {
    fn err(message: impl Into<String>) -> Self {
        Self {
            score: 0.0,
            passed: false,
            risk_tier: RiskTier::Block,
            recommended_difficulty: 4,
            message: message.into(),
            token: None,
            action: None,
            reasons: vec![],
        }
    }
}

#[derive(Deserialize, Debug, Default)]
struct ChallengeQuery {
    sitekey: Option<String>,
    action: Option<String>,
    step_up: Option<bool>,
}

#[derive(Serialize)]
struct ChallengeResponse {
    challenge_id: String,
    expires_at: i64,
    difficulty: usize,
    public_key: String,
    kid: String,
    algorithm: &'static str,
    session_key: String,
}

#[derive(Serialize)]
struct JwkKey {
    kty: &'static str,
    crv: &'static str,
    x: String,
    r#use: &'static str,
    alg: &'static str,
    kid: String,
}

#[derive(Serialize)]
struct JwksResponse {
    keys: Vec<JwkKey>,
}

#[derive(Deserialize, Debug)]
struct CompatSiteVerifyRequest {
    secret: Option<String>,
    response: String,
    #[allow(dead_code)]
    remoteip: Option<String>,
    expected_hostname: Option<String>,
    expected_action: Option<String>,
}

#[derive(Serialize)]
struct CompatSiteVerifyResponse {
    success: bool,
    challenge_ts: String,
    hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_tier: Option<String>,
    #[serde(rename = "error-codes")]
    error_codes: Vec<String>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    federation_enabled: bool,
    state_backend: &'static str,
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
    model_path: String,
    model_version: u64,
}

#[derive(Serialize)]
pub struct RecentThreatIntelRecord {
    pub timestamp: i64,
    pub source_node: String,
    pub anonymized_signature: String,
    pub score: f64,
    pub log_source: String,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn derive_session_key(payload_secret_key: &[u8; 32], challenge_id: &str) -> [u8; 32] {
    derive_domain_key(payload_secret_key, "aes256gcm-session", challenge_id)
}

fn verify_pow(pow: &PoWData, required_difficulty: usize, expected_prefix: Option<&str>) -> bool {
    if let Some(prefix) = expected_prefix {
        if pow.prefix != prefix {
            return false;
        }
    }
    let diff = required_difficulty.clamp(1, 8);
    let mut hasher = Sha256::new();
    let msg = format!("{}{}", pow.prefix, pow.nonce);
    hasher.update(msg.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let zeros = "0".repeat(diff);
    hash_hex.starts_with(&zeros) && hash_hex == pow.hash
}

fn compute_adaptive_difficulty(state: &AppState, step_up: bool) -> usize {
    let failed = state.metrics.verify_failed_total.load(Ordering::Relaxed);
    let total = state.metrics.verify_requests_total.load(Ordering::Relaxed);
    let mut diff = state.base_pow_difficulty;
    // Automatically raise PoW difficulty by +1 under sustained attack (bot ratio > 50% with volume)
    if total >= 50 && (failed * 2) > total {
        diff = (diff + 1).min(5);
    }
    if step_up {
        diff = (diff + 1).min(6);
    }
    diff
}

fn client_dir() -> String {
    env::var("OPEN_SENTINEL_CLIENT_DIR")
        .or_else(|_| env::var("CLIENT_DIR"))
        .unwrap_or_else(|_| "../client".to_string())
}

fn data_dir() -> String {
    env::var("OPEN_SENTINEL_DATA_DIR")
        .or_else(|_| env::var("DATA_DIR"))
        .unwrap_or_else(|_| "data".to_string())
}

fn allowed_origins() -> Vec<String> {
    let origins = env::var("ALLOWED_ORIGINS")
        .or_else(|_| env::var("CORS_ALLOWED_ORIGINS"))
        .unwrap_or_else(|_| "http://localhost:8080,http://127.0.0.1:8080".to_string());

    origins
        .split(',')
        .map(|origin| origin.trim())
        .filter(|origin| !origin.is_empty())
        .map(|origin| origin.to_string())
        .collect()
}

fn build_cors(allowed_origins: &[String]) -> Cors {
    let mut cors = Cors::default()
        .allow_any_method()
        .allow_any_header()
        .max_age(3600);

    for origin in allowed_origins {
        cors = cors.allowed_origin(origin);
    }

    cors
}

fn rate_limit_settings() -> (u32, i64) {
    let max_requests = env::var("RATE_LIMIT_MAX_REQUESTS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(60);
    let window_seconds = env::var("RATE_LIMIT_WINDOW_SECONDS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(60);

    (max_requests, window_seconds.saturating_mul(1000))
}

fn threat_intel_max_bytes() -> u64 {
    env::var("THREAT_INTEL_MAX_BYTES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(5 * 1024 * 1024)
}

fn rotate_threat_intel_log(log_path: &std::path::Path, max_bytes: u64) -> std::io::Result<()> {
    let metadata = match std::fs::metadata(log_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    if metadata.len() <= max_bytes {
        return Ok(());
    }

    let rotated_path = log_path.with_extension("log.1");
    let _ = std::fs::remove_file(&rotated_path);
    std::fs::rename(log_path, rotated_path)
}

fn append_threat_intel_record(
    log_path_str: &str,
    max_bytes: u64,
    timestamp: i64,
    source_node: &str,
    anonymized_signature: &str,
    score: f64,
) -> std::io::Result<()> {
    let log_path = std::path::Path::new(log_path_str);
    rotate_threat_intel_log(log_path, max_bytes)?;

    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .and_then(|mut file| {
            use std::io::Write;
            writeln!(
                file,
                "{},{},{},{:.4}",
                timestamp,
                source_node.replace([',', '\n', '\r'], ""),
                anonymized_signature.replace([',', '\n', '\r'], ""),
                score
            )
        })
}

fn parse_threat_intel_record(line: &str, log_source: &str) -> Option<RecentThreatIntelRecord> {
    let mut parts = line.trim().splitn(4, ',');
    let timestamp = parts.next()?.parse::<i64>().ok()?;
    let source_node = parts.next()?.to_string();
    let anonymized_signature = parts.next()?.to_string();
    let score = parts.next()?.parse::<f64>().ok()?;

    Some(RecentThreatIntelRecord {
        timestamp,
        source_node,
        anonymized_signature,
        score,
        log_source: log_source.to_string(),
    })
}

pub fn read_recent_threat_intel_records(
    state: &web::Data<AppState>,
    limit: usize,
) -> std::io::Result<Vec<RecentThreatIntelRecord>> {
    let log_path = std::path::Path::new(&state.threat_intel_log_path);
    let rotated_path = log_path.with_extension("log.1");

    let mut records = Vec::new();
    for path in [rotated_path.as_path(), log_path] {
        let log_source = path.to_string_lossy().to_string();
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Some(record) = parse_threat_intel_record(&line, &log_source) {
                records.push(record);
            }
        }
    }

    records.sort_by_key(|right| std::cmp::Reverse(right.timestamp));
    records.truncate(limit);
    Ok(records)
}

fn parse_payload_secret_key_value(key_value: &str) -> std::io::Result<[u8; 32]> {
    let bytes = hex::decode(key_value.trim()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PAYLOAD_SECRET_KEY must be valid hex",
        )
    })?;

    if bytes.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PAYLOAD_SECRET_KEY must decode to exactly 32 bytes",
        ));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn parse_payload_secret_key() -> std::io::Result<[u8; 32]> {
    let key_value = env::var("PAYLOAD_SECRET_KEY").map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PAYLOAD_SECRET_KEY must be set to a 64-character hex string",
        )
    })?;
    parse_payload_secret_key_value(&key_value)
}

fn load_cached_sensor(client_root: &str) -> Option<CachedAsset> {
    let sensor_path = std::path::Path::new(client_root).join("src/sensor.js");
    let body = std::fs::read_to_string(sensor_path).ok()?;
    let etag = format!("\"{}\"", hex::encode(&Sha256::digest(body.as_bytes())[..12]));
    Some(CachedAsset { body, etag })
}

fn req_hostname(req: &HttpRequest) -> String {
    if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if let Some((_, rest)) = origin.split_once("://") {
            let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("");
            if !host.is_empty() {
                return host.to_ascii_lowercase();
            }
        }
    }
    req.connection_info()
        .host()
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_ascii_lowercase()
}

fn maybe_fire_bot_surge_webhook(state: &web::Data<AppState>, current_ms: i64) {
    let webhook_url = match &state.alert_webhook_url {
        Some(u) => u.clone(),
        None => return,
    };
    let failed = state.metrics.verify_failed_total.load(Ordering::Relaxed);
    if failed < state.alert_bot_surge_threshold {
        return;
    }
    let last = state.last_webhook_alert_ms.load(Ordering::Relaxed) as i64;
    // Cooldown: at most 1 webhook alert every 5 minutes
    if current_ms - last < 300_000 {
        return;
    }
    if state
        .last_webhook_alert_ms
        .compare_exchange(
            last as u64,
            current_ms as u64,
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return;
    }

    let client = state.http_client.clone();
    let payload = serde_json::json!({
        "event": "opensentinel_bot_surge",
        "timestamp_utc": format_rfc3339_utc(current_ms / 1000),
        "verify_failed_total": failed,
        "verify_requests_total": state.metrics.verify_requests_total.load(Ordering::Relaxed),
        "rate_limited_total": state.metrics.rate_limited_total.load(Ordering::Relaxed),
    });

    actix_web::rt::spawn(async move {
        if let Err(e) = client.post(&webhook_url).json(&payload).send().await {
            log::warn!("{{\"event\":\"webhook_alert_failed\",\"error\":\"{}\"}}", e);
        }
    });
}

// --- Handlers ---

async fn healthz(state: web::Data<AppState>) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .health_checks_total
        .fetch_add(1, Ordering::Relaxed);
    HttpResponse::Ok().json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        federation_enabled: state.federation_enabled,
        state_backend: state.store.backend_name(),
    })
}

async fn readyz(state: web::Data<AppState>) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .readiness_checks_total
        .fetch_add(1, Ordering::Relaxed);
    match ml::check_ready() {
        Ok((model_path, model_version)) => HttpResponse::Ok().json(ReadyResponse {
            status: "ready",
            model_path,
            model_version,
        }),
        Err(error) => {
            state
                .metrics
                .readiness_failed_total
                .fetch_add(1, Ordering::Relaxed);
            HttpResponse::ServiceUnavailable().json(serde_json::json!({
                "status": "not_ready",
                "error": error,
                "model_path": ml::model_path()
            }))
        }
    }
}

async fn get_challenge(
    req: HttpRequest,
    query: web::Query<ChallengeQuery>,
    state: web::Data<AppState>,
) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let current_ms = now_ms();
    let client_ip = extract_client_ip(&req, &state.trusted_proxies);

    // Rate-limit /challenge to prevent DoS exhaustion
    if state
        .store
        .check_rate_limit(
            &format!("ch:{}", client_ip),
            state.rate_limit_max_requests.saturating_mul(2),
            state.rate_limit_window_ms,
            current_ms,
        )
        .await
        .is_err()
    {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return HttpResponse::TooManyRequests()
            .json(VerifyResponse::err("Rate limit exceeded. Please retry later."));
    }

    // Validate multi-tenant sitekey + hostname/action binding if configured
    let hostname = req_hostname(&req);
    if state.site_registry.is_enforced() {
        let sk = match query.sitekey.as_deref() {
            Some(s) if !s.is_empty() => s,
            _ => {
                return HttpResponse::BadRequest()
                    .json(VerifyResponse::err("Missing required sitekey."));
            }
        };
        let site = match state.site_registry.get_by_sitekey(sk) {
            Some(cfg) => cfg,
            None => {
                return HttpResponse::Forbidden()
                    .json(VerifyResponse::err("Unknown sitekey."));
            }
        };
        if !state.site_registry.hostname_allowed(site, &hostname) {
            return HttpResponse::Forbidden()
                .json(VerifyResponse::err("Hostname not authorised for sitekey."));
        }
        if let Some(ref action) = query.action {
            if !state.site_registry.action_allowed(site, action) {
                return HttpResponse::Forbidden()
                    .json(VerifyResponse::err("Action not permitted for sitekey."));
            }
        }
    }

    let expires_at = current_ms + 90_000;
    let difficulty = compute_adaptive_difficulty(&state, query.step_up.unwrap_or(false));
    let random_a: u64 = rand::random();
    let random_b: u64 = rand::random();
    let nonce_id = hex::encode(Sha256::digest(
        format!("{}:{}:{}:{}", current_ms, random_a, random_b, hostname).as_bytes(),
    ));

    let claims = ChallengeClaims {
        id: nonce_id,
        exp: expires_at,
        diff: difficulty,
        sitekey: query.sitekey.clone(),
        action: query.action.clone(),
    };

    // Stateless HMAC-authenticated challenge token (works seamlessly across all K8s replicas)
    let challenge_id = mint_challenge_token(&state.payload_secret_key, &claims);
    let session_key_hex = hex::encode(derive_session_key(&state.payload_secret_key, &challenge_id));
    let pubkey_hex = hex::encode(state.key_ring.primary_verifying_key().to_bytes());

    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(ChallengeResponse {
            challenge_id,
            expires_at,
            difficulty,
            public_key: pubkey_hex,
            kid: state.key_ring.primary_kid().to_string(),
            algorithm: "Ed25519-AES-256-GCM",
            session_key: session_key_hex,
        })
}

async fn verify(
    req: HttpRequest,
    encoded_data: web::Json<EncodedVerifyRequest>,
    state: web::Data<AppState>,
) -> impl Responder {
    let started = Instant::now();
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .verify_requests_total
        .fetch_add(1, Ordering::Relaxed);

    let current_ms = now_ms();
    let client_ip = extract_client_ip(&req, &state.trusted_proxies);
    let ip_hash = hash_client_ip_for_log(&state.payload_secret_key, &client_ip);
    let hostname = req_hostname(&req);

    // 1. Rate-limit BEFORE expensive decryption / ONNX work
    if state
        .store
        .check_rate_limit(
            &format!("vf:{}", client_ip),
            state.rate_limit_max_requests,
            state.rate_limit_window_ms,
            current_ms,
        )
        .await
        .is_err()
    {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return HttpResponse::TooManyRequests()
            .json(VerifyResponse::err("Rate limit exceeded. Please retry later."));
    }

    // 2. Decode ciphertext & IV
    let cipher_bytes = match base64::engine::general_purpose::STANDARD.decode(&encoded_data.data) {
        Ok(b) if b.len() <= 256 * 1024 => b,
        _ => {
            return HttpResponse::BadRequest()
                .json(VerifyResponse::err("Invalid or oversized data encoding."))
        }
    };
    let iv_bytes = match base64::engine::general_purpose::STANDARD.decode(&encoded_data.iv) {
        Ok(b) => b,
        Err(_) => {
            return HttpResponse::BadRequest().json(VerifyResponse::err("Invalid IV encoding."))
        }
    };
    if iv_bytes.len() != 12 {
        return HttpResponse::BadRequest().json(VerifyResponse::err("Invalid IV length."));
    }

    // 3. Validate HMAC-signed stateless challenge_id & enforce single-use redemption
    let challenge_claims: Option<ChallengeClaims> = match encoded_data.challenge_id.as_deref() {
        Some(cid) if !cid.is_empty() => {
            match verify_challenge_token(&state.payload_secret_key, cid, current_ms) {
                Ok(claims) => {
                    let ttl_ms = (claims.exp - current_ms).max(10_000);
                    if !state
                        .store
                        .consume_single_use("challenge", &claims.id, ttl_ms, current_ms)
                        .await
                    {
                        return HttpResponse::BadRequest()
                            .json(VerifyResponse::err("Challenge already redeemed."));
                    }
                    Some(claims)
                }
                Err(msg) => {
                    return HttpResponse::BadRequest().json(VerifyResponse::err(msg));
                }
            }
        }
        _ => {
            if !state.allow_legacy_stateless_verify {
                return HttpResponse::BadRequest()
                    .json(VerifyResponse::err("Missing required challenge_id."));
            }
            None
        }
    };

    // 4. Decrypt payload strictly with derived per-challenge key (no static master fallback unless legacy opted-in)
    let iv_arr: [u8; 12] = match iv_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            return HttpResponse::BadRequest().json(VerifyResponse::err("Invalid IV length."));
        }
    };
    let nonce = Nonce::from(iv_arr);
    let decrypted_bytes = if let Some(cid) = encoded_data.challenge_id.as_deref() {
        let session_key = derive_session_key(&state.payload_secret_key, cid);
        let cipher = match Aes256Gcm::new_from_slice(&session_key) {
            Ok(c) => c,
            Err(_) => {
                return HttpResponse::InternalServerError()
                    .json(VerifyResponse::err("Cipher initialisation error."));
            }
        };
        match cipher.decrypt(&nonce, cipher_bytes.as_ref()) {
            Ok(b) => b,
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(VerifyResponse::err("Failed to decrypt payload."));
            }
        }
    } else {
        let master_cipher = match Aes256Gcm::new_from_slice(&state.payload_secret_key) {
            Ok(c) => c,
            Err(_) => {
                return HttpResponse::InternalServerError()
                    .json(VerifyResponse::err("Cipher initialisation error."));
            }
        };
        match master_cipher.decrypt(&nonce, cipher_bytes.as_ref()) {
            Ok(b) => b,
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(VerifyResponse::err("Failed to decrypt payload."));
            }
        }
    };

    let data: RawVerifyRequest = match serde_json::from_slice(&decrypted_bytes) {
        Ok(d) => d,
        Err(_) => {
            return HttpResponse::BadRequest()
                .json(VerifyResponse::err("Invalid payload structure."))
        }
    };

    if let Some(ref inner_cid) = data.challenge_id {
        if encoded_data.challenge_id.as_deref() != Some(inner_cid.as_str()) {
            return HttpResponse::BadRequest()
                .json(VerifyResponse::err("Challenge binding mismatch."));
        }
    }

    // 5. Enforce timestamp freshness (5-minute window)
    if (current_ms - data.timestamp).abs() > 300_000 {
        return HttpResponse::BadRequest()
            .json(VerifyResponse::err("Request timestamp invalid or expired."));
    }

    // 6. Enforce sitekey & action consistency with challenge
    let effective_sitekey = challenge_claims
        .as_ref()
        .and_then(|c| c.sitekey.clone())
        .or_else(|| encoded_data.sitekey.clone())
        .or_else(|| data.sitekey.clone());
    let effective_action = challenge_claims
        .as_ref()
        .and_then(|c| c.action.clone())
        .or_else(|| encoded_data.action.clone())
        .or_else(|| data.action.clone());

    if state.site_registry.is_enforced() {
        let sk = match effective_sitekey.as_deref() {
            Some(s) => s,
            None => {
                return HttpResponse::BadRequest()
                    .json(VerifyResponse::err("Missing required sitekey."));
            }
        };
        let site = match state.site_registry.get_by_sitekey(sk) {
            Some(cfg) => cfg,
            None => {
                return HttpResponse::Forbidden().json(VerifyResponse::err("Unknown sitekey."));
            }
        };
        if !state.site_registry.hostname_allowed(site, &hostname) {
            return HttpResponse::Forbidden()
                .json(VerifyResponse::err("Hostname not authorised for sitekey."));
        }
        if let Some(ref act) = effective_action {
            if !state.site_registry.action_allowed(site, act) {
                return HttpResponse::Forbidden()
                    .json(VerifyResponse::err("Action not permitted for sitekey."));
            }
        }
    }

    // 7. Verify Proof-of-Work (bound to challenge_id & server-mandated difficulty when challenge present)
    let pow = match &data.pow {
        Some(p) => p,
        None => {
            return HttpResponse::BadRequest().json(VerifyResponse::err("Missing Proof of Work."));
        }
    };

    let required_diff = challenge_claims
        .as_ref()
        .map(|c| c.diff)
        .unwrap_or(state.base_pow_difficulty);
    let expected_prefix = encoded_data
        .challenge_id
        .as_deref()
        .filter(|_| challenge_claims.is_some());

    let nonce_key = format!("{}-{}", pow.prefix, pow.nonce);
    if !state
        .store
        .consume_single_use("pow", &nonce_key, 300_000, current_ms)
        .await
    {
        return HttpResponse::BadRequest().json(VerifyResponse::err("Replay attack detected."));
    }

    if !verify_pow(pow, required_diff, expected_prefix) {
        return HttpResponse::BadRequest().json(VerifyResponse::err("Invalid Proof of Work."));
    }

    // 8. Extract expanded behavioural features & query federated threat intel
    let features = extract_features(&data);
    let cluster_sig = ml::compute_cluster_signature(&features);
    let fed_penalty = state
        .store
        .lookup_threat_penalty(&cluster_sig, current_ms)
        .await;

    // Offload pooled ONNX inference onto Actix blocking thread pool so async workers never stall
    let base_diff = state.base_pow_difficulty;
    let infer_start = Instant::now();
    let outcome = match web::block(move || evaluate_behaviour(&features, fed_penalty, base_diff))
        .await
    {
        Ok(res) => res,
        Err(_) => {
            return HttpResponse::InternalServerError()
                .json(VerifyResponse::err("Inference worker unavailable."));
        }
    };
    state.metrics.inference_latency.observe(infer_start.elapsed());

    // Record shadow model agreement metrics if shadow model active
    if let Some(shadow_score) = outcome.shadow_score {
        state
            .metrics
            .shadow_evaluations_total
            .fetch_add(1, Ordering::Relaxed);
        let shadow_passed = shadow_score >= 0.70;
        if shadow_passed == outcome.passed {
            state
                .metrics
                .shadow_agreements_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    // Update metrics by risk tier
    match outcome.risk_tier {
        RiskTier::Allow => {
            state
                .metrics
                .verify_success_total
                .fetch_add(1, Ordering::Relaxed);
        }
        RiskTier::StepUpPow => {
            state
                .metrics
                .risk_step_up_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .verify_failed_total
                .fetch_add(1, Ordering::Relaxed);
        }
        RiskTier::ChallengeFallback => {
            state
                .metrics
                .risk_fallback_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .verify_failed_total
                .fetch_add(1, Ordering::Relaxed);
        }
        RiskTier::Block => {
            state
                .metrics
                .risk_block_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .verify_failed_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    // Structured JSON log with hashed IP only (zero PII)
    log::info!(
        "{{\"event\":\"verify\",\"ip_hash\":\"{}\",\"passed\":{},\"score\":{:.3},\"risk_tier\":\"{}\",\"action\":\"{}\"}}",
        ip_hash,
        outcome.passed,
        outcome.score,
        outcome.risk_tier.as_str(),
        effective_action.as_deref().unwrap_or("default")
    );

    // 9. Share confirmed bot cluster over federated gossip & check surge webhook
    if !outcome.passed {
        maybe_fire_bot_surge_webhook(&state, current_ms);

        if outcome.risk_tier == RiskTier::Block {
            state
                .store
                .record_threat_signature(
                    &outcome.cluster_signature,
                    1.0 - outcome.score,
                    900_000,
                    current_ms,
                )
                .await;
        }

        if state.federation_enabled && outcome.risk_tier == RiskTier::Block {
            let source_node = env::var("NODE_URL").unwrap_or_else(|_| {
                env::var("NODE_ID").unwrap_or_else(|_| "anonymous_node".into())
            });
            let payload_str = format!(
                "{}_{:.4}_{}_{}",
                outcome.cluster_signature, outcome.score, current_ms, source_node
            );
            let sig_bytes = state
                .key_ring
                .primary_signing_key()
                .sign(payload_str.as_bytes());
            let intel = ThreatIntelPayload {
                anonymized_signature: outcome.cluster_signature.clone(),
                score: outcome.score,
                timestamp: current_ms,
                source_node,
                signature: Some(hex::encode(sig_bytes.to_bytes())),
                hop_count: 0,
            };

            let peers: Vec<String> = lock_recover(&state.trusted_peers).keys().cloned().collect();
            let client = state.http_client.clone();
            let allow_insecure = state.allow_insecure_peers;

            actix_web::rt::spawn(async move {
                for peer in peers {
                    let url = format!("{}/api/federation/intel", peer.trim_end_matches('/'));
                    if validate_outbound_url(&url, allow_insecure).is_err() {
                        continue;
                    }
                    let _ = client.post(&url).json(&intel).send().await;
                }
            });
        }
    }

    // 10. Mint Ed25519 verification JWT with unique jti for one-time redemption
    let jti = hex::encode(Sha256::digest(
        format!("{}:{}:{}", current_ms, rand::random::<u64>(), ip_hash).as_bytes(),
    ));
    let token = state.key_ring.create_jwt(&JwtClaimsInput {
        passed: outcome.passed,
        score: outcome.score,
        risk_tier: outcome.risk_tier.as_str(),
        timestamp_ms: current_ms,
        jti: &jti,
        hostname: &hostname,
        action: effective_action.as_deref(),
        sitekey: effective_sitekey.as_deref(),
    });

    let message = match outcome.risk_tier {
        RiskTier::Allow => "Verification successful. Human behaviour pattern confirmed.",
        RiskTier::StepUpPow => {
            "Additional verification required. Please complete stepped-up Proof-of-Work."
        }
        RiskTier::ChallengeFallback => {
            "Insufficient behavioural signal. Please use the accessible confirmation fallback."
        }
        RiskTier::Block => "Verification failed. Automated behaviour pattern detected.",
    };

    state.metrics.verify_latency.observe(started.elapsed());

    let verify_resp = VerifyResponse {
        score: outcome.score,
        passed: outcome.passed,
        risk_tier: outcome.risk_tier,
        recommended_difficulty: outcome.recommended_difficulty,
        message: message.to_string(),
        token: Some(token.clone()),
        action: effective_action,
        reasons: outcome.reasons,
    };

    if outcome.passed {
        let pp_header = build_privacy_pass_header(
            &hostname,
            state.key_ring.primary_verifying_key().as_bytes(),
            jti.as_bytes(),
        );
        HttpResponse::Ok()
            .insert_header(("WWW-Authenticate", pp_header))
            .insert_header(("Private-Token", token))
            .json(verify_resp)
    } else {
        HttpResponse::Ok().json(verify_resp)
    }
}

async fn jwks(state: web::Data<AppState>) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let keys = state
        .key_ring
        .jwks_entries()
        .into_iter()
        .map(|(kid, vk)| JwkKey {
            kty: "OKP",
            crv: "Ed25519",
            x: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.as_bytes()),
            r#use: "sig",
            alg: "Ed25519",
            kid,
        })
        .collect();

    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "public, max-age=300"))
        .json(JwksResponse { keys })
}

/// RFC 9578 Privacy Pass Issuer Directory endpoint.
async fn privacy_pass_directory(state: web::Data<AppState>) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let token_keys: Vec<serde_json::Value> = state
        .key_ring
        .jwks_entries()
        .into_iter()
        .map(|(kid, vk)| {
            serde_json::json!({
                "token-type": 2,
                "token-key": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.as_bytes()),
                "not-before": 0,
                "kid": kid
            })
        })
        .collect();

    HttpResponse::Ok()
        .content_type("application/private-token-issuer-directory")
        .insert_header((header::CACHE_CONTROL, "public, max-age=300"))
        .json(serde_json::json!({
            "issuer-request-uri": "/verify",
            "token-keys": token_keys
        }))
}

async fn compat_siteverify(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<AppState>,
) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let current_ms = now_ms();
    let client_ip = extract_client_ip(&req, &state.trusted_proxies);
    let default_hostname = req_hostname(&req);
    let ts_rfc3339 = format_rfc3339_utc(now_secs());

    if state
        .store
        .check_rate_limit(
            &format!("sv:{}", client_ip),
            state.rate_limit_max_requests.saturating_mul(3),
            state.rate_limit_window_ms,
            current_ms,
        )
        .await
        .is_err()
    {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return HttpResponse::TooManyRequests().json(CompatSiteVerifyResponse {
            success: false,
            challenge_ts: ts_rfc3339,
            hostname: default_hostname,
            action: None,
            score: None,
            risk_tier: None,
            error_codes: vec!["rate-limited".into()],
        });
    }

    let parsed: Option<CompatSiteVerifyRequest> = serde_json::from_slice(&body)
        .ok()
        .or_else(|| serde_urlencoded::from_bytes(&body).ok())
        .or_else(|| {
            if req.query_string().is_empty() {
                None
            } else {
                serde_urlencoded::from_str(req.query_string()).ok()
            }
        });

    let req_data = match parsed {
        Some(d) if !d.response.trim().is_empty() => d,
        _ => {
            return HttpResponse::Ok().json(CompatSiteVerifyResponse {
                success: false,
                challenge_ts: ts_rfc3339,
                hostname: default_hostname,
                action: None,
                score: None,
                risk_tier: None,
                error_codes: vec!["missing-input-response".into()],
            });
        }
    };

    // Multi-tenant secret validation when SITE_KEYS_JSON is configured
    let matched_site = if state.site_registry.is_enforced() {
        let provided_secret = match req_data.secret.as_deref() {
            Some(s) if !s.is_empty() => s,
            _ => {
                return HttpResponse::Ok().json(CompatSiteVerifyResponse {
                    success: false,
                    challenge_ts: ts_rfc3339,
                    hostname: default_hostname,
                    action: None,
                    score: None,
                    risk_tier: None,
                    error_codes: vec!["missing-input-secret".into()],
                });
            }
        };
        match state.site_registry.find_by_secret(provided_secret) {
            Some(cfg) => Some(cfg.clone()),
            None => {
                return HttpResponse::Ok().json(CompatSiteVerifyResponse {
                    success: false,
                    challenge_ts: ts_rfc3339,
                    hostname: default_hostname,
                    action: None,
                    score: None,
                    risk_tier: None,
                    error_codes: vec!["invalid-input-secret".into()],
                });
            }
        }
    } else {
        None
    };

    let claims = match state.key_ring.verify_jwt(&req_data.response) {
        Ok(c) => c,
        Err(err_code) => {
            return HttpResponse::Ok().json(CompatSiteVerifyResponse {
                success: false,
                challenge_ts: ts_rfc3339,
                hostname: default_hostname,
                action: None,
                score: None,
                risk_tier: None,
                error_codes: vec![err_code],
            });
        }
    };

    let token_hostname = claims
        .get("hostname")
        .and_then(|v| v.as_str())
        .unwrap_or(&default_hostname)
        .to_string();
    let token_action = claims
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let token_score = claims.get("score").and_then(|v| v.as_f64());
    let token_tier = claims
        .get("risk_tier")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let challenge_ts = claims
        .get("iat")
        .and_then(|v| v.as_i64())
        .map(format_rfc3339_utc)
        .unwrap_or(ts_rfc3339);

    let mut error_codes = Vec::new();

    if !claims
        .get("passed")
        .and_then(|p| p.as_bool())
        .unwrap_or(false)
    {
        error_codes.push("verification-failed".to_string());
    }

    // Site key ownership & hostname check
    if let Some(ref site) = matched_site {
        if let Some(token_sk) = claims.get("sitekey").and_then(|v| v.as_str()) {
            if token_sk != site.sitekey {
                error_codes.push("invalid-input-secret".to_string());
            }
        }
        if !state.site_registry.hostname_allowed(site, &token_hostname) {
            error_codes.push("hostname-mismatch".to_string());
        }
    }

    if let Some(ref expected_host) = req_data.expected_hostname {
        if !expected_host.eq_ignore_ascii_case(&token_hostname) {
            error_codes.push("hostname-mismatch".to_string());
        }
    }

    if let Some(ref expected_act) = req_data.expected_action {
        if token_action.as_deref() != Some(expected_act.as_str()) {
            error_codes.push("action-mismatch".to_string());
        }
    }

    // Enforce strict one-time token redemption using `jti`
    if error_codes.is_empty() {
        let jti_key = claims
            .get("jti")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| hex::encode(Sha256::digest(req_data.response.as_bytes())));

        if !state
            .store
            .consume_single_use("siteverify_jti", &jti_key, 360_000, current_ms)
            .await
        {
            state
                .metrics
                .token_replay_blocked_total
                .fetch_add(1, Ordering::Relaxed);
            error_codes.push("timeout-or-duplicate".to_string());
        }
    }

    HttpResponse::Ok().json(CompatSiteVerifyResponse {
        success: error_codes.is_empty(),
        challenge_ts,
        hostname: token_hostname,
        action: token_action,
        score: token_score,
        risk_tier: token_tier,
        error_codes,
    })
}

async fn serve_sensor_js(req: HttpRequest, state: web::Data<AppState>) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    if let Some(ref cached) = state.cached_sensor_js {
        if let Some(inm) = req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
        {
            if inm.trim() == cached.etag {
                return HttpResponse::NotModified()
                    .insert_header((header::ETAG, cached.etag.clone()))
                    .finish();
            }
        }
        return HttpResponse::Ok()
            .content_type("application/javascript; charset=utf-8")
            .insert_header((header::CACHE_CONTROL, "public, max-age=3600"))
            .insert_header((header::ETAG, cached.etag.clone()))
            .body(cached.body.clone());
    }

    // Fallback load via blocking pool if cache was empty at boot
    let dir = client_dir();
    match web::block(move || std::fs::read_to_string(std::path::Path::new(&dir).join("src/sensor.js")))
        .await
    {
        Ok(Ok(contents)) => HttpResponse::Ok()
            .content_type("application/javascript; charset=utf-8")
            .insert_header((header::CACHE_CONTROL, "public, max-age=3600"))
            .body(contents),
        _ => HttpResponse::InternalServerError().body("Sensor script not found"),
    }
}

async fn receive_threat_intel(
    intel: web::Json<ThreatIntelPayload>,
    req: HttpRequest,
    state: web::Data<AppState>,
) -> impl Responder {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    if !state.federation_enabled {
        return HttpResponse::Forbidden().body("Federation is disabled on this node");
    }

    let current_ms = now_ms();
    let client_ip = extract_client_ip(&req, &state.trusted_proxies);
    if state
        .store
        .check_rate_limit(
            &format!("fed:{}", client_ip),
            state.rate_limit_max_requests.saturating_mul(2),
            state.rate_limit_window_ms,
            current_ms,
        )
        .await
        .is_err()
    {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return HttpResponse::TooManyRequests()
            .json(VerifyResponse::err("Federation rate limit exceeded."));
    }

    // Require registered peer with valid Ed25519 verifying key (no unsigned federation ingest)
    let pubkey = {
        let trusted = lock_recover(&state.trusted_peers);
        trusted.get(&intel.source_node).cloned()
    };

    let pubkey = match pubkey {
        Some(pk) => pk,
        None => {
            return HttpResponse::Forbidden().json(VerifyResponse::err("Unauthorised peer."));
        }
    };

    let sig_hex = match &intel.signature {
        Some(s) => s,
        None => {
            return HttpResponse::Forbidden()
                .json(VerifyResponse::err("Missing cryptographic signature."));
        }
    };

    let sig_bytes = match hex::decode(sig_hex) {
        Ok(b) => b,
        Err(_) => {
            return HttpResponse::BadRequest()
                .json(VerifyResponse::err("Invalid signature format."));
        }
    };

    let signature = match Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => {
            return HttpResponse::BadRequest().json(VerifyResponse::err("Malformed signature."));
        }
    };

    // Support both exact `{score}` and fixed `{score:.4}` formatting for peer compatibility
    let canonical_a = format!(
        "{}_{}_{}_{}",
        intel.anonymized_signature, intel.score, intel.timestamp, intel.source_node
    );
    let canonical_b = format!(
        "{}_{:.4}_{}_{}",
        intel.anonymized_signature, intel.score, intel.timestamp, intel.source_node
    );
    if pubkey.verify(canonical_a.as_bytes(), &signature).is_err()
        && pubkey.verify(canonical_b.as_bytes(), &signature).is_err()
    {
        return HttpResponse::Forbidden()
            .json(VerifyResponse::err("Signature verification failed."));
    }

    if !(0.0..=0.7).contains(&intel.score) || intel.anonymized_signature.is_empty() {
        return HttpResponse::BadRequest()
            .json(VerifyResponse::err("Invalid threat signature data."));
    }

    // Deduplicate federated signatures via shared store
    if !state
        .store
        .consume_single_use("fed_intel", &intel.anonymized_signature, 900_000, current_ms)
        .await
    {
        return HttpResponse::Ok().json(VerifyResponse {
            score: 1.0,
            passed: true,
            risk_tier: RiskTier::Allow,
            recommended_difficulty: state.base_pow_difficulty,
            message: "Threat intelligence already known.".into(),
            token: None,
            action: None,
            reasons: vec![],
        });
    }

    state
        .metrics
        .federation_ingests_total
        .fetch_add(1, Ordering::Relaxed);

    // Feed threat signature directly into live behavioural scoring engine
    state
        .store
        .record_threat_signature(
            &intel.anonymized_signature,
            1.0 - intel.score,
            900_000,
            current_ms,
        )
        .await;

    // Offload disk persistence onto blocking pool
    let log_path = state.threat_intel_log_path.clone();
    let max_bytes = state.threat_intel_max_bytes;
    let ts = intel.timestamp;
    let src = intel.source_node.clone();
    let sig = intel.anonymized_signature.clone();
    let score = intel.score;
    let _ = web::block(move || append_threat_intel_record(&log_path, max_bytes, ts, &src, &sig, score))
        .await;

    // Enforce gossip hop TTL (max 3 hops) + SSRF validation
    if intel.hop_count < 3 {
        let peers: Vec<String> = lock_recover(&state.trusted_peers).keys().cloned().collect();
        let client = state.http_client.clone();
        let allow_insecure = state.allow_insecure_peers;
        let mut forward = intel.into_inner();
        forward.hop_count = forward.hop_count.saturating_add(1);
        let origin_node = forward.source_node.clone();

        actix_web::rt::spawn(async move {
            for peer in peers {
                if peer == origin_node {
                    continue;
                }
                let url = format!("{}/api/federation/intel", peer.trim_end_matches('/'));
                if validate_outbound_url(&url, allow_insecure).is_err() {
                    continue;
                }
                let _ = client.post(&url).json(&forward).send().await;
            }
        });
    }

    HttpResponse::Ok().json(VerifyResponse {
        score: 1.0,
        passed: true,
        risk_tier: RiskTier::Allow,
        recommended_difficulty: state.base_pow_difficulty,
        message: "Threat intelligence ingested successfully.".into(),
        token: None,
        action: None,
        reasons: vec![],
    })
}

fn check_operator_auth(req: &HttpRequest, state: &AppState, prefer_metrics_token: bool) -> bool {
    let required_token = if prefer_metrics_token {
        state
            .metrics_token
            .as_deref()
            .or(state.admin_token.as_deref())
    } else {
        state.admin_token.as_deref()
    };
    match required_token {
        Some(_) => verify_admin_auth(req, required_token),
        None => true,
    }
}

async fn metrics(req: HttpRequest, state: web::Data<AppState>) -> impl Responder {
    if !check_operator_auth(&req, &state, true) {
        return HttpResponse::Unauthorized().body("Unauthorised");
    }
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let m = &state.metrics;
    let mut body = format!(
        concat!(
            "# TYPE opensentinel_requests_total counter\n",
            "opensentinel_requests_total {}\n",
            "# TYPE opensentinel_verify_requests_total counter\n",
            "opensentinel_verify_requests_total {}\n",
            "# TYPE opensentinel_federation_ingests_total counter\n",
            "opensentinel_federation_ingests_total {}\n",
            "# TYPE opensentinel_rate_limited_total counter\n",
            "opensentinel_rate_limited_total {}\n",
            "# TYPE opensentinel_health_checks_total counter\n",
            "opensentinel_health_checks_total {}\n",
            "# TYPE opensentinel_readiness_checks_total counter\n",
            "opensentinel_readiness_checks_total {}\n",
            "# TYPE opensentinel_readiness_failed_total counter\n",
            "opensentinel_readiness_failed_total {}\n",
            "# TYPE opensentinel_verify_failed_total counter\n",
            "opensentinel_verify_failed_total {}\n",
            "# TYPE opensentinel_verify_success_total counter\n",
            "opensentinel_verify_success_total {}\n",
            "# TYPE opensentinel_risk_step_up_total counter\n",
            "opensentinel_risk_step_up_total {}\n",
            "# TYPE opensentinel_risk_fallback_total counter\n",
            "opensentinel_risk_fallback_total {}\n",
            "# TYPE opensentinel_risk_block_total counter\n",
            "opensentinel_risk_block_total {}\n",
            "# TYPE opensentinel_token_replay_blocked_total counter\n",
            "opensentinel_token_replay_blocked_total {}\n",
            "# TYPE opensentinel_shadow_evaluations_total counter\n",
            "opensentinel_shadow_evaluations_total {}\n",
            "# TYPE opensentinel_shadow_agreements_total counter\n",
            "opensentinel_shadow_agreements_total {}\n",
            "# TYPE opensentinel_model_reloads_total counter\n",
            "opensentinel_model_reloads_total {}\n"
        ),
        m.requests_total.load(Ordering::Relaxed),
        m.verify_requests_total.load(Ordering::Relaxed),
        m.federation_ingests_total.load(Ordering::Relaxed),
        m.rate_limited_total.load(Ordering::Relaxed),
        m.health_checks_total.load(Ordering::Relaxed),
        m.readiness_checks_total.load(Ordering::Relaxed),
        m.readiness_failed_total.load(Ordering::Relaxed),
        m.verify_failed_total.load(Ordering::Relaxed),
        m.verify_success_total.load(Ordering::Relaxed),
        m.risk_step_up_total.load(Ordering::Relaxed),
        m.risk_fallback_total.load(Ordering::Relaxed),
        m.risk_block_total.load(Ordering::Relaxed),
        m.token_replay_blocked_total.load(Ordering::Relaxed),
        m.shadow_evaluations_total.load(Ordering::Relaxed),
        m.shadow_agreements_total.load(Ordering::Relaxed),
        m.model_reloads_total.load(Ordering::Relaxed),
    );
    body.push_str(&m.verify_latency.render_prometheus("opensentinel_verify_duration_seconds"));
    body.push_str(
        &m.inference_latency
            .render_prometheus("opensentinel_inference_duration_seconds"),
    );

    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4")
        .body(body)
}

async fn reload_model_endpoint(req: HttpRequest, state: web::Data<AppState>) -> impl Responder {
    if state.admin_token.is_none() || !verify_admin_auth(&req, state.admin_token.as_deref()) {
        return HttpResponse::Unauthorized().json(VerifyResponse::err("Unauthorised."));
    }
    match web::block(ml::reload_models).await {
        Ok(Ok((path, version, has_shadow))) => {
            state
                .metrics
                .model_reloads_total
                .fetch_add(1, Ordering::Relaxed);
            HttpResponse::Ok().json(serde_json::json!({
                "status": "reloaded",
                "model_path": path,
                "model_version": version,
                "shadow_loaded": has_shadow
            }))
        }
        Ok(Err(err)) => HttpResponse::InternalServerError().json(VerifyResponse::err(err)),
        Err(_) => HttpResponse::InternalServerError()
            .json(VerifyResponse::err("Model reload worker failed.")),
    }
}

async fn discover_peers(req: HttpRequest, state: web::Data<AppState>) -> impl Responder {
    if !check_operator_auth(&req, &state, false) {
        return HttpResponse::Unauthorized().json(VerifyResponse::err("Unauthorised."));
    }
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let peers: Vec<serde_json::Value> = lock_recover(&state.trusted_peers)
        .iter()
        .map(|(url, vk)| {
            serde_json::json!({
                "url": url,
                "pubkey": hex::encode(vk.as_bytes())
            })
        })
        .collect();
    HttpResponse::Ok().json(peers)
}

async fn recent_threat_intel(
    req: HttpRequest,
    query: web::Query<HashMap<String, String>>,
    state: web::Data<AppState>,
) -> impl Responder {
    if !check_operator_auth(&req, &state, false) {
        return HttpResponse::Unauthorized().json(VerifyResponse::err("Unauthorised."));
    }
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(25)
        .clamp(1, 100);

    let state_clone = state.clone();
    match web::block(move || read_recent_threat_intel_records(&state_clone, limit)).await {
        Ok(Ok(records)) => HttpResponse::Ok().json(records),
        _ => HttpResponse::InternalServerError()
            .json(VerifyResponse::err("Failed to read threat intel records.")),
    }
}

// --- Behavioural Feature Extraction ---

fn extract_features(data: &RawVerifyRequest) -> BehaviouralFeatures {
    // Combine mouse + touch trajectories for modality-agnostic kinematics
    let pointer_events: Vec<(f64, f64, f64)> = if !data.mouse_events.is_empty() {
        data.mouse_events.clone()
    } else {
        data.touch_events.clone()
    };

    let (avg_deviation, avg_speed, speed_variance, accel_variance) = if pointer_events.len() >= 3 {
        let dev = calculate_avg_deviation(&pointer_events);
        let (spd, var, acc_var) = calculate_kinematics(&pointer_events);
        (dev, spd, var, acc_var)
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };

    let (keystroke_interval, keystroke_variance) = if data.key_events.len() >= 2 {
        calculate_keystroke_stats(&data.key_events)
    } else {
        (180.0, 60.0)
    };

    let (dwell_mean, dwell_variance) = calculate_dwell_stats(&data.key_dwell_ms);

    let total_trust = data.trusted_event_count + data.untrusted_event_count;
    let trusted_ratio = if total_trust > 0 {
        data.trusted_event_count as f64 / total_trust as f64
    } else {
        1.0
    };

    BehaviouralFeatures {
        avg_deviation,
        avg_speed,
        speed_variance,
        accel_variance,
        keystroke_interval,
        keystroke_variance,
        dwell_mean,
        dwell_variance,
        touch_count: data.touch_events.len(),
        scroll_count: data.scroll_events.len(),
        pointer_count: pointer_events.len(),
        key_count: data.key_events.len(),
        trusted_ratio,
        time_to_first_interaction_ms: data.time_to_first_interaction_ms,
        webdriver_detected: data.webdriver_detected,
        has_touch_capability: data.has_touch_capability,
        accessible_confirmed: data.accessible_confirmed,
    }
}

fn calculate_avg_deviation(events: &[(f64, f64, f64)]) -> f64 {
    if events.len() < 3 {
        return 0.0;
    }
    let start = events.first().unwrap();
    let end = events.last().unwrap();
    let a = start.1 - end.1;
    let b = end.0 - start.0;
    let c = start.0 * end.1 - end.0 * start.1;
    let denominator = (a * a + b * b).sqrt();
    if denominator == 0.0 {
        return 0.0;
    }
    let mut total_deviation = 0.0;
    for point in events {
        total_deviation += (a * point.0 + b * point.1 + c).abs() / denominator;
    }
    total_deviation / events.len() as f64
}

fn calculate_kinematics(events: &[(f64, f64, f64)]) -> (f64, f64, f64) {
    let mut speeds = Vec::new();
    let mut dts = Vec::new();
    for window in events.windows(2) {
        let dx = window[1].0 - window[0].0;
        let dy = window[1].1 - window[0].1;
        let dt = window[1].2 - window[0].2;
        if dt > 0.0 {
            speeds.push((dx * dx + dy * dy).sqrt() / dt);
            dts.push(dt);
        }
    }
    if speeds.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let avg_speed = speeds.iter().sum::<f64>() / speeds.len() as f64;
    let speed_var = speeds
        .iter()
        .map(|s| (s - avg_speed).powi(2))
        .sum::<f64>()
        / speeds.len() as f64;

    let mut accels = Vec::new();
    for (pair, &dt) in speeds.windows(2).zip(dts.iter().skip(1)) {
        if dt > 0.0 {
            accels.push((pair[1] - pair[0]) / dt);
        }
    }
    let accel_var = if accels.is_empty() {
        0.0
    } else {
        let mean_a = accels.iter().sum::<f64>() / accels.len() as f64;
        accels.iter().map(|a| (a - mean_a).powi(2)).sum::<f64>() / accels.len() as f64
    };
    (avg_speed, speed_var, accel_var)
}

fn calculate_keystroke_stats(events: &[(String, f64)]) -> (f64, f64) {
    let mut intervals = Vec::new();
    for window in events.windows(2) {
        let dt = window[1].1 - window[0].1;
        if dt >= 0.0 {
            intervals.push(dt);
        }
    }
    if intervals.is_empty() {
        return (180.0, 60.0);
    }
    let avg = intervals.iter().sum::<f64>() / intervals.len() as f64;
    let var = intervals.iter().map(|i| (i - avg).powi(2)).sum::<f64>() / intervals.len() as f64;
    (avg, var)
}

fn calculate_dwell_stats(dwells: &[f64]) -> (f64, f64) {
    let valid: Vec<f64> = dwells
        .iter()
        .copied()
        .filter(|&d| d.is_finite() && d > 0.0 && d < 5000.0)
        .collect();
    if valid.is_empty() {
        return (0.0, 0.0);
    }
    let mean = valid.iter().sum::<f64>() / valid.len() as f64;
    let var = valid.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / valid.len() as f64;
    (mean, var)
}

#[derive(Deserialize)]
struct DiscoveredPeer {
    url: String,
    pubkey: String,
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));

    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let address = format!("0.0.0.0:{}", port);
    let client_dir_path = client_dir();
    let allowed_origins = allowed_origins();
    let data_dir = data_dir();
    let threat_intel_log_path = std::path::Path::new(&data_dir)
        .join("threat_intel.log")
        .to_string_lossy()
        .to_string();
    let threat_intel_max_bytes = threat_intel_max_bytes();
    let (rate_limit_max_requests, rate_limit_window_ms) = rate_limit_settings();
    let base_pow_difficulty = env::var("POW_DIFFICULTY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(3)
        .clamp(2, 6);
    let allow_legacy_stateless_verify =
        env::var("ALLOW_LEGACY_STATELESS_VERIFY").unwrap_or_else(|_| "false".into()) == "true";
    let allow_insecure_peers =
        env::var("ALLOW_INSECURE_PEERS").unwrap_or_else(|_| "false".into()) == "true";

    std::fs::create_dir_all(&data_dir)?;

    let federation_enabled =
        env::var("FEDERATION_ENABLED").unwrap_or_else(|_| "false".to_string()) == "true";
    let trusted_peers_env = env::var("TRUSTED_PEERS").unwrap_or_default();
    let trusted_peers_keys_env = env::var("TRUSTED_PEERS_PUBKEYS").unwrap_or_default();

    let mut trusted_peers: HashMap<String, VerifyingKey> = HashMap::new();
    if !trusted_peers_env.is_empty() {
        let peers: Vec<String> = trusted_peers_env
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let pubkeys: Vec<String> = trusted_peers_keys_env
            .split(',')
            .map(|s| s.trim().to_string())
            .collect();

        for (i, peer) in peers.iter().enumerate() {
            if validate_outbound_url(peer, allow_insecure_peers).is_err() {
                log::warn!("Skipping untrusted/unsafe peer URL: {}", peer);
                continue;
            }
            if let Some(pk_hex) = pubkeys.get(i).filter(|s| !s.is_empty()) {
                if let Some(vk) = parse_verifying_key_hex(pk_hex) {
                    trusted_peers.insert(peer.clone(), vk);
                }
            }
        }
    }

    let payload_secret_key = parse_payload_secret_key()?;
    let key_ring = KeyRing::from_env(&payload_secret_key);
    let site_registry = SiteRegistry::from_env();
    let trusted_proxies = TrustedProxyList::from_env();
    let store = StateStore::from_env();
    let admin_token = env::var("ADMIN_TOKEN").ok().filter(|s| !s.is_empty());
    let metrics_token = env::var("METRICS_TOKEN").ok().filter(|s| !s.is_empty());

    let alert_webhook_url = env::var("ALERT_WEBHOOK_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .and_then(|u| match validate_outbound_url(&u, allow_insecure_peers) {
            Ok(()) => Some(u),
            Err(e) => {
                log::warn!("Ignoring invalid ALERT_WEBHOOK_URL: {}", e);
                None
            }
        });
    let alert_bot_surge_threshold = env::var("ALERT_BOT_SURGE_THRESHOLD")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(100);

    let cached_sensor_js = load_cached_sensor(&client_dir_path);

    let app_state = web::Data::new(AppState {
        store,
        metrics: AppMetrics::default(),
        trusted_peers: Mutex::new(trusted_peers),
        federation_enabled,
        allow_insecure_peers,
        http_client: Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap(),
        key_ring,
        site_registry,
        trusted_proxies,
        payload_secret_key,
        threat_intel_log_path,
        threat_intel_max_bytes,
        rate_limit_max_requests,
        rate_limit_window_ms,
        base_pow_difficulty,
        allow_legacy_stateless_verify,
        admin_token,
        metrics_token,
        alert_webhook_url,
        alert_bot_surge_threshold,
        last_webhook_alert_ms: AtomicU64::new(0),
        cached_sensor_js,
        start_time: Instant::now(),
    });

    // Warm up ONNX session pool on boot
    if let Err(e) = ml::check_ready() {
        log::warn!("ONNX model not yet ready at startup: {}", e);
    }

    log::info!(
        "{{\"event\":\"server_start\",\"address\":\"{}\",\"kid\":\"{}\",\"state_backend\":\"{}\",\"multi_tenant\":{}}}",
        address,
        app_state.key_ring.primary_kid(),
        app_state.store.backend_name(),
        app_state.site_registry.is_enforced()
    );

    if federation_enabled {
        if let Ok(discovery_url) = env::var("FEDERATION_DISCOVERY_URL") {
            if validate_outbound_url(&discovery_url, allow_insecure_peers).is_ok() {
                let state_clone = app_state.clone();
                actix_web::rt::spawn(async move {
                    let mut interval = actix_web::rt::time::interval(Duration::from_secs(60));
                    loop {
                        interval.tick().await;
                        match state_clone.http_client.get(&discovery_url).send().await {
                            Ok(resp) if resp.status().is_success() => {
                                if let Ok(peers) = resp.json::<Vec<DiscoveredPeer>>().await {
                                    let mut trusted = lock_recover(&state_clone.trusted_peers);
                                    for p in peers {
                                        if validate_outbound_url(
                                            &p.url,
                                            state_clone.allow_insecure_peers,
                                        )
                                        .is_err()
                                        {
                                            continue;
                                        }
                                        if let Some(vk) = parse_verifying_key_hex(&p.pubkey) {
                                            trusted.entry(p.url).or_insert(vk);
                                        }
                                    }
                                }
                            }
                            _ => log::warn!("Failed to fetch authenticated peers from discovery"),
                        }
                    }
                });
            }
        }
    }

    HttpServer::new(move || {
        let cors = build_cors(&allowed_origins);
        App::new()
            .app_data(app_state.clone())
            .wrap(cors)
            .wrap(middleware::Logger::default())
            .service(web::resource("/healthz").route(web::get().to(healthz)))
            .service(web::resource("/readyz").route(web::get().to(readyz)))
            .service(web::resource("/metrics").route(web::get().to(metrics)))
            .service(web::resource("/challenge").route(web::get().to(get_challenge)))
            .service(web::resource("/.well-known/jwks.json").route(web::get().to(jwks)))
            .service(
                web::resource("/.well-known/private-token-issuer-directory")
                    .route(web::get().to(privacy_pass_directory)),
            )
            .service(
                web::resource("/compat/siteverify")
                    .route(web::post().to(compat_siteverify))
                    .route(web::get().to(compat_siteverify)),
            )
            .service(
                web::resource("/api/admin/reload-model")
                    .route(web::post().to(reload_model_endpoint)),
            )
            .service(
                web::resource("/api/federation/recent").route(web::get().to(recent_threat_intel)),
            )
            .service(
                web::resource("/api/federation/discovery").route(web::get().to(discover_peers)),
            )
            .service(web::resource("/verify").route(web::post().to(verify)))
            .service(
                web::resource("/api/federation/intel").route(web::post().to(receive_threat_intel)),
            )
            .service(web::resource("/api/dashboard").route(web::get().to(dashboard::dashboard)))
            .service(web::resource("/src/sensor.js").route(web::get().to(serve_sensor_js)))
            .service(fs::Files::new("/", client_dir_path.clone()).index_file("index.html"))
    })
    .bind(address)?
    .run()
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{constant_time_eq, SiteConfig};
    use actix_web::{body::to_bytes, test as actix_test, App};
    use ed25519_dalek::SigningKey;

    fn test_state(federation_enabled: bool, sites: Vec<SiteConfig>) -> web::Data<AppState> {
        let secret = [7u8; 32];
        let primary = SigningKey::from_bytes(&[11u8; 32]);
        let previous = SigningKey::from_bytes(&[22u8; 32]).verifying_key();
        web::Data::new(AppState {
            store: StateStore::new_in_memory(),
            metrics: AppMetrics::default(),
            trusted_peers: Mutex::new(HashMap::new()),
            federation_enabled,
            allow_insecure_peers: false,
            http_client: Client::builder().build().expect("test client"),
            key_ring: KeyRing::new(primary, vec![previous]),
            site_registry: SiteRegistry::from_configs(sites),
            trusted_proxies: TrustedProxyList::parse("10.0.0.0/8"),
            payload_secret_key: secret,
            threat_intel_log_path: "threat_intel_test.log".to_string(),
            threat_intel_max_bytes: 1024,
            rate_limit_max_requests: 60,
            rate_limit_window_ms: 60_000,
            base_pow_difficulty: 3,
            allow_legacy_stateless_verify: false,
            admin_token: Some("test_admin_token".to_string()),
            metrics_token: Some("test_metrics_token".to_string()),
            alert_webhook_url: None,
            alert_bot_surge_threshold: 100,
            last_webhook_alert_ms: AtomicU64::new(0),
            cached_sensor_js: Some(CachedAsset {
                body: "/* sensor */".to_string(),
                etag: "\"abc123\"".to_string(),
            }),
            start_time: Instant::now(),
        })
    }

    #[test]
    fn constant_time_equality_works() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn ssrf_validator_blocks_private_and_metadata_urls() {
        assert!(validate_outbound_url("https://node.azanianeagle.co.za", false).is_ok());
        assert!(validate_outbound_url("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_outbound_url("https://127.0.0.1:8080/intel", false).is_err());
        assert!(validate_outbound_url("https://10.0.0.5/intel", false).is_err());
        assert!(validate_outbound_url("https://localhost/intel", false).is_err());
        assert!(validate_outbound_url("file:///etc/passwd", false).is_err());
    }

    #[test]
    fn rfc3339_formatting_matches_epoch_and_known_date() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn key_ring_supports_zero_downtime_rotation() {
        let old_key = SigningKey::from_bytes(&[33u8; 32]);
        let new_key = SigningKey::from_bytes(&[44u8; 32]);
        let old_ring = KeyRing::new(old_key.clone(), vec![]);
        let rotated_ring = KeyRing::new(new_key, vec![old_key.verifying_key()]);

        let token = old_ring.create_jwt(&JwtClaimsInput {
            passed: true,
            score: 0.92,
            risk_tier: "allow",
            timestamp_ms: now_ms(),
            jti: "jti-rotate-1",
            hostname: "opensentinel.azanianeagle.co.za",
            action: Some("login"),
            sitekey: None,
        });
        let claims = rotated_ring
            .verify_jwt(&token)
            .expect("rotated ring must verify tokens signed by previous key");
        assert_eq!(claims["action"], "login");
        assert_eq!(rotated_ring.jwks_entries().len(), 2);
    }

    #[actix_web::test]
    async fn siteverify_enforces_secret_action_hostname_and_one_time_redemption() {
        let state = test_state(
            false,
            vec![SiteConfig {
                sitekey: "pk_live_za".into(),
                secret: "sk_live_za".into(),
                hostnames: vec!["*.azanianeagle.co.za".into()],
                actions: vec!["login".into(), "checkout".into()],
            }],
        );
        let app = actix_test::init_service(
            App::new().app_data(state.clone()).service(
                web::resource("/compat/siteverify").route(web::post().to(compat_siteverify)),
            ),
        )
        .await;

        let token = state.key_ring.create_jwt(&JwtClaimsInput {
            passed: true,
            score: 0.91,
            risk_tier: "allow",
            timestamp_ms: now_ms(),
            jti: "jti-once-123",
            hostname: "opensentinel.azanianeagle.co.za",
            action: Some("login"),
            sitekey: Some("pk_live_za"),
        });

        // Wrong secret rejected
        let bad_secret = actix_test::TestRequest::post()
            .uri("/compat/siteverify")
            .set_json(serde_json::json!({ "secret": "wrong", "response": token }))
            .to_request();
        let resp = actix_test::call_service(&app, bad_secret).await;
        let body = String::from_utf8(to_bytes(resp.into_body()).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("invalid-input-secret"));

        // Action mismatch rejected (without consuming token)
        let bad_action = actix_test::TestRequest::post()
            .uri("/compat/siteverify")
            .set_json(serde_json::json!({
                "secret": "sk_live_za",
                "response": token,
                "expected_action": "checkout"
            }))
            .to_request();
        let resp = actix_test::call_service(&app, bad_action).await;
        let body = String::from_utf8(to_bytes(resp.into_body()).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("action-mismatch"));

        // First valid redemption succeeds with RFC 3339 challenge_ts
        let good_req = actix_test::TestRequest::post()
            .uri("/compat/siteverify")
            .set_json(serde_json::json!({
                "secret": "sk_live_za",
                "response": token,
                "expected_hostname": "opensentinel.azanianeagle.co.za",
                "expected_action": "login"
            }))
            .to_request();
        let resp = actix_test::call_service(&app, good_req).await;
        let body = String::from_utf8(to_bytes(resp.into_body()).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("\"success\":true"));
        assert!(body.contains("T") && body.contains("Z"));

        // Second redemption of same token fails as duplicate replay
        let replay_req = actix_test::TestRequest::post()
            .uri("/compat/siteverify")
            .set_json(serde_json::json!({
                "secret": "sk_live_za",
                "response": token,
                "expected_action": "login"
            }))
            .to_request();
        let resp = actix_test::call_service(&app, replay_req).await;
        let body = String::from_utf8(to_bytes(resp.into_body()).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("timeout-or-duplicate"));
    }

    #[actix_web::test]
    async fn metrics_requires_auth_and_exposes_histograms() {
        let state = test_state(false, vec![]);
        let app = actix_test::init_service(
            App::new()
                .app_data(state)
                .service(web::resource("/metrics").route(web::get().to(metrics))),
        )
        .await;

        let unauth = actix_test::TestRequest::get().uri("/metrics").to_request();
        assert_eq!(
            actix_test::call_service(&app, unauth).await.status(),
            actix_web::http::StatusCode::UNAUTHORIZED
        );

        let authed = actix_test::TestRequest::get()
            .uri("/metrics")
            .insert_header(("Authorization", "Bearer test_metrics_token"))
            .to_request();
        let resp = actix_test::call_service(&app, authed).await;
        assert!(resp.status().is_success());
        let body = String::from_utf8(to_bytes(resp.into_body()).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("opensentinel_verify_duration_seconds_bucket"));
        assert!(body.contains("opensentinel_readiness_failed_total"));
    }

    #[test]
    fn behavioural_engine_distinguishes_humans_mobile_and_bots() {
        let desktop_human = BehaviouralFeatures {
            avg_deviation: 12.4,
            avg_speed: 0.85,
            speed_variance: 0.24,
            accel_variance: 0.015,
            keystroke_interval: 165.0,
            keystroke_variance: 1800.0,
            dwell_mean: 92.0,
            dwell_variance: 320.0,
            pointer_count: 30,
            key_count: 10,
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: 820.0,
            ..Default::default()
        };
        let mobile_human = BehaviouralFeatures {
            touch_count: 6,
            scroll_count: 4,
            avg_deviation: 2.1,
            trusted_ratio: 1.0,
            time_to_first_interaction_ms: 600.0,
            has_touch_capability: true,
            ..Default::default()
        };
        let linear_webdriver_bot = BehaviouralFeatures {
            avg_deviation: 0.01,
            avg_speed: 15.0,
            speed_variance: 0.00001,
            keystroke_interval: 12.0,
            keystroke_variance: 0.2,
            pointer_count: 25,
            key_count: 12,
            trusted_ratio: 0.2,
            webdriver_detected: true,
            ..Default::default()
        };

        let d_out = evaluate_behaviour(&desktop_human, 0.0, 3);
        let m_out = evaluate_behaviour(&mobile_human, 0.0, 3);
        let b_out = evaluate_behaviour(&linear_webdriver_bot, 0.0, 3);

        assert!(d_out.passed, "desktop human should pass: {:?}", d_out);
        assert!(m_out.passed, "mobile touch human should pass: {:?}", m_out);
        assert!(!b_out.passed && b_out.risk_tier == RiskTier::Block);
    }
}
