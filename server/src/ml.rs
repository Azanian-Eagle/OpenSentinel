use ndarray::Array2;
use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::env;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

/// Default session pool size for concurrent ONNX inference across Actix workers.
fn pool_size() -> usize {
    env::var("OPEN_SENTINEL_ML_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 16)
}

pub fn model_path() -> String {
    env::var("OPEN_SENTINEL_MODEL_PATH")
        .or_else(|_| env::var("MODEL_PATH"))
        .unwrap_or_else(|_| "model.onnx".to_string())
}

pub fn shadow_model_path() -> Option<String> {
    env::var("OPEN_SENTINEL_SHADOW_MODEL_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

struct SessionPool {
    sessions: Vec<Mutex<Session>>,
    next: AtomicUsize,
    path: String,
    version: u64,
}

static ORT_ENV: OnceLock<Result<Environment, String>> = OnceLock::new();

fn ort_environment() -> Result<&'static Environment, String> {
    ORT_ENV
        .get_or_init(|| {
            ort::init()
                .with_name("opensentinel")
                .build()
                .map_err(|e| format!("Failed to initialize ORT environment: {}", e))
        })
        .as_ref()
        .map_err(Clone::clone)
}

impl SessionPool {
    fn load(path: &str, version: u64) -> Result<Self, String> {
        let env = ort_environment()?;
        let count = pool_size();
        let mut sessions = Vec::with_capacity(count);
        for _ in 0..count {
            let session = Session::builder(env)
                .map_err(|e| format!("Failed to create ORT builder: {}", e))?
                .with_optimization_level(GraphOptimizationLevel::Level3)
                .map_err(|e| format!("Failed to set ORT optimisation level: {}", e))?
                .with_intra_threads(1)
                .map_err(|e| format!("Failed to configure ORT threads: {}", e))?
                .commit_from_file(path)
                .map_err(|e| format!("Failed to load ONNX model at {}: {}", path, e))?;
            sessions.push(Mutex::new(session));
        }
        Ok(Self {
            sessions,
            next: AtomicUsize::new(0),
            path: path.to_string(),
            version,
        })
    }

    /// Runs ONNX inference and extracts calibrated human probability from `outputs[1]` when
    /// available (RandomForest with `zipmap=False`), falling back gracefully to `outputs[0]`.
    /// Returns `(human_probability, is_calibrated_probability)`.
    fn predict(&self, features: &[f32; 5]) -> Result<(f64, bool), String> {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.sessions.len();
        let mut session = match self.sessions[idx].lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        let input_array = Array2::<f32>::from_shape_vec((1, 5), features.to_vec())
            .map_err(|e| format!("Invalid feature tensor shape: {}", e))?;
        let tensor = Tensor::from_array(input_array)
            .map_err(|e| format!("Failed to construct ONNX tensor: {}", e))?;

        let outputs = session
            .run(ort::inputs!["float_input" => tensor.view()])
            .map_err(|e| format!("ONNX inference error: {}", e))?;

        // Prefer calibrated class-1 (human) probability tensor if exported (`zipmap=False`)
        if outputs.len() >= 2 {
            if let Ok((_, probs)) = outputs[1].try_extract_tensor::<f32>() {
                if probs.len() >= 2 {
                    let human_prob = probs[1] as f64;
                    if human_prob.is_finite() {
                        return Ok((human_prob.clamp(0.0, 1.0), true));
                    }
                }
            }
        }

        let (_, labels) = outputs[0]
            .try_extract_tensor::<i64>()
            .map_err(|e| format!("Failed to extract label tensor: {}", e))?;
        let label = labels.first().copied().unwrap_or(0);
        Ok((if label == 1 { 0.85 } else { 0.15 }, false))
    }
}

struct ModelRegistry {
    primary: Result<SessionPool, String>,
    shadow: Option<SessionPool>,
    reload_count: u64,
}

static REGISTRY: OnceLock<RwLock<ModelRegistry>> = OnceLock::new();

fn registry() -> &'static RwLock<ModelRegistry> {
    REGISTRY.get_or_init(|| {
        let primary = SessionPool::load(&model_path(), 1);
        let shadow = shadow_model_path().and_then(|p| match SessionPool::load(&p, 1) {
            Ok(pool) => {
                log::info!("{{\"event\":\"shadow_model_loaded\",\"path\":\"{}\"}}", p);
                Some(pool)
            }
            Err(e) => {
                log::warn!("Shadow model failed to load ({}): {}", p, e);
                None
            }
        });
        RwLock::new(ModelRegistry {
            primary,
            shadow,
            reload_count: 1,
        })
    })
}

/// Checks if the primary ONNX session pool is loaded and ready.
pub fn check_ready() -> Result<(String, u64), String> {
    let guard = match registry().read() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match &guard.primary {
        Ok(pool) => Ok((pool.path.clone(), pool.version)),
        Err(err) => Err(err.clone()),
    }
}

/// Zero-downtime hot-reload of primary and optional shadow ONNX models.
pub fn reload_models() -> Result<(String, u64, bool), String> {
    let next_ver = {
        let guard = match registry().read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.reload_count + 1
    };

    let path = model_path();
    let new_primary = SessionPool::load(&path, next_ver)?;
    let new_shadow = shadow_model_path().and_then(|p| SessionPool::load(&p, next_ver).ok());
    let has_shadow = new_shadow.is_some();

    let mut guard = match registry().write() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.primary = Ok(new_primary);
    guard.shadow = new_shadow;
    guard.reload_count = next_ver;

    Ok((path, next_ver, has_shadow))
}

/// Kept for backwards compatibility with existing tests.
#[allow(dead_code)]
pub fn predict_bot_probability(
    avg_deviation: f64,
    avg_speed: f64,
    speed_variance: f64,
    keystroke_interval: f64,
    keystroke_variance: f64,
) -> Result<f64, Box<dyn std::error::Error>> {
    let (primary_score, _, _) = predict_with_shadow(&[
        avg_deviation as f32,
        avg_speed as f32,
        speed_variance as f32,
        keystroke_interval as f32,
        keystroke_variance as f32,
    ])
    .map_err(std::io::Error::other)?;
    Ok(primary_score)
}

/// Evaluates primary model and optional shadow/canary model without blocking enforcement.
pub fn predict_with_shadow(features: &[f32; 5]) -> Result<(f64, bool, Option<f64>), String> {
    let guard = match registry().read() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let primary_pool = guard.primary.as_ref().map_err(|e| e.clone())?;
    let (primary_prob, is_calibrated) = primary_pool.predict(features)?;
    let shadow_prob = guard
        .shadow
        .as_ref()
        .and_then(|sp| sp.predict(features).ok().map(|(p, _)| p));
    Ok((primary_prob, is_calibrated, shadow_prob))
}

/// Risk tier returned by the adaptive evaluation engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Allow,
    StepUpPow,
    ChallengeFallback,
    Block,
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskTier::Allow => "allow",
            RiskTier::StepUpPow => "step_up_pow",
            RiskTier::ChallengeFallback => "challenge_fallback",
            RiskTier::Block => "block",
        }
    }
}

/// Full behavioural feature vector extracted from mouse, touch, scroll, keyboard, and integrity cues.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BehaviouralFeatures {
    pub avg_deviation: f64,
    pub avg_speed: f64,
    pub speed_variance: f64,
    pub accel_variance: f64,
    pub keystroke_interval: f64,
    pub keystroke_variance: f64,
    pub dwell_mean: f64,
    pub dwell_variance: f64,
    pub touch_count: usize,
    pub scroll_count: usize,
    pub pointer_count: usize,
    pub key_count: usize,
    pub trusted_ratio: f64,
    pub time_to_first_interaction_ms: f64,
    pub webdriver_detected: bool,
    pub has_touch_capability: bool,
    pub accessible_confirmed: bool,
}

#[derive(Clone, Debug)]
pub struct EvaluationOutcome {
    pub score: f64,
    pub passed: bool,
    pub risk_tier: RiskTier,
    pub recommended_difficulty: usize,
    pub cluster_signature: String,
    pub shadow_score: Option<f64>,
    pub reasons: Vec<&'static str>,
}

/// Quantised behavioural cluster hash (replaces colliding `mouse_len_key_len` signature).
pub fn compute_cluster_signature(f: &BehaviouralFeatures) -> String {
    let dev_bucket = (f.avg_deviation * 2.0).round() as i64;
    let spd_bucket = (f.avg_speed * 5.0).round() as i64;
    let var_bucket = (f.speed_variance * 10.0).round() as i64;
    let key_bucket = (f.keystroke_interval / 25.0).round() as i64;
    let dwell_bucket = (f.dwell_mean / 20.0).round() as i64;
    let payload = format!(
        "v2:{}:{}:{}:{}:{}:wd={}:tr={}",
        dev_bucket,
        spd_bucket,
        var_bucket,
        key_bucket,
        dwell_bucket,
        f.webdriver_detected as u8,
        (f.trusted_ratio * 10.0).round() as i64
    );
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Computes hybrid human probability combining local ONNX inference, calibrated physiological heuristics
/// (supporting desktop, mobile/touch, keyboard-only/assistive, and autofill), automation integrity
/// checks, and federated threat penalties.
pub fn evaluate_behaviour(
    features: &BehaviouralFeatures,
    federated_penalty: f64,
    base_pow_difficulty: usize,
) -> EvaluationOutcome {
    let mut reasons: Vec<&'static str> = Vec::new();

    // 1. Hard automation integrity signals (privacy-preserving, non-fingerprinting)
    if features.webdriver_detected {
        reasons.push("webdriver_flag");
    }
    if features.trusted_ratio < 0.5 && (features.pointer_count + features.key_count) >= 3 {
        reasons.push("untrusted_synthetic_events");
    }

    // 2. Check interaction modality: desktop mouse, mobile touch/scroll, keyboard-only, or sparse/autofill
    let total_signals =
        features.pointer_count + features.touch_count + features.key_count + features.scroll_count;

    if total_signals == 0 && !features.accessible_confirmed {
        return EvaluationOutcome {
            score: 0.15,
            passed: false,
            risk_tier: RiskTier::ChallengeFallback,
            recommended_difficulty: (base_pow_difficulty + 1).min(5),
            cluster_signature: compute_cluster_signature(features),
            shadow_score: None,
            reasons: vec!["no_interaction_telemetry"],
        };
    }

    // 3. Query ONNX model (with calibrated probability output) when pointer or key data exists
    let onnx_features = [
        features.avg_deviation as f32,
        features.avg_speed as f32,
        features.speed_variance as f32,
        features.keystroke_interval as f32,
        features.keystroke_variance as f32,
    ];
    let (onnx_result, shadow_prob) = match predict_with_shadow(&onnx_features) {
        Ok((p, is_calibrated, s)) => (Some((p, is_calibrated)), s),
        Err(e) => {
            log::warn!("ONNX inference fallback to physiological scorer: {}", e);
            (None, None)
        }
    };

    // 4. Calibrated physiological score across all modalities (corrects px/ms scale & supports mobile/a11y)
    let mut heuristic: f64 = 0.50;

    // Desktop / pointer trajectory dynamics
    if features.pointer_count >= 5 {
        if features.avg_deviation >= 0.6 {
            heuristic += 0.18;
        } else {
            heuristic -= 0.28;
            reasons.push("linear_pointer_trajectory");
        }

        // Human cursor speed in px/ms is typically 0.05..=4.5 with non-zero variance
        if features.avg_speed > 6.5 {
            heuristic -= 0.30;
            reasons.push("superhuman_cursor_speed");
        } else if features.avg_speed >= 0.03 && features.speed_variance >= 0.002 {
            heuristic += 0.14;
        } else if features.speed_variance < 0.0002 {
            heuristic -= 0.22;
            reasons.push("constant_velocity_cursor");
        }

        if features.accel_variance > 0.0001 {
            heuristic += 0.06;
        }
    }

    // Mobile / touch / scroll dynamics (prevents false positives on phones & tablets)
    if features.touch_count >= 2 || (features.has_touch_capability && features.scroll_count >= 2) {
        heuristic += 0.20;
        if features.avg_deviation >= 0.3 || features.scroll_count >= 2 {
            heuristic += 0.10;
        }
    }

    // Keystroke flight + dwell dynamics (supports keyboard-only & assistive technology users)
    if features.key_count >= 2 {
        if features.keystroke_interval < 35.0 {
            heuristic -= 0.30;
            reasons.push("superhuman_typing_speed");
        } else if features.keystroke_interval <= 1200.0 && features.keystroke_variance >= 15.0 {
            heuristic += 0.18;
        } else if features.keystroke_variance < 5.0 {
            heuristic -= 0.25;
            reasons.push("robotic_keystroke_cadence");
        }

        if (25.0..=350.0).contains(&features.dwell_mean) && features.dwell_variance >= 8.0 {
            heuristic += 0.08;
        }
    }

    // Natural human hesitation before first interaction (bots often fire at 0-15 ms)
    if features.time_to_first_interaction_ms >= 150.0 {
        heuristic += 0.05;
    } else if features.time_to_first_interaction_ms > 0.0
        && features.time_to_first_interaction_ms < 25.0
        && features.pointer_count < 3
    {
        heuristic -= 0.12;
        reasons.push("instantaneous_submission");
    }

    // Accessible step-up confirmation bonus (WCAG fallback for screen-reader / autofill users)
    if features.accessible_confirmed && !features.webdriver_detected && features.trusted_ratio >= 0.8
    {
        heuristic = heuristic.max(0.76);
    }

    // Integrity penalties
    if features.webdriver_detected {
        heuristic -= 0.45;
    }
    if features.trusted_ratio < 0.5 && total_signals >= 3 {
        heuristic -= 0.40;
    }

    heuristic = heuristic.clamp(0.0, 1.0);

    // Blend ONNX probability with physiological scorer (down-weight legacy binary fallback)
    let mut combined = if let Some((ml_p, is_calibrated)) = onnx_result {
        if features.pointer_count >= 5 || features.key_count >= 2 {
            let ml_weight = if is_calibrated { 0.45 } else { 0.25 };
            (ml_weight * ml_p + (1.0 - ml_weight) * heuristic).clamp(0.0, 1.0)
        } else {
            // Touch/scroll/accessible-only sessions rely primarily on modality-aware scorer
            heuristic
        }
    } else {
        heuristic
    };

    // Apply federated threat penalty
    if federated_penalty > 0.0 {
        combined = (combined - federated_penalty).clamp(0.0, 1.0);
        reasons.push("federated_threat_match");
    }

    // Hard cap when explicit automation flags fire
    if features.webdriver_detected || (features.trusted_ratio < 0.5 && total_signals >= 3) {
        combined = combined.min(0.25);
    }

    // Adaptive risk tiers
    let (risk_tier, passed, recommended_difficulty) = if combined >= 0.70 {
        (RiskTier::Allow, true, base_pow_difficulty)
    } else if combined >= 0.45 {
        (
            RiskTier::StepUpPow,
            false,
            (base_pow_difficulty + 1).min(5),
        )
    } else if combined >= 0.25 && !features.webdriver_detected {
        (
            RiskTier::ChallengeFallback,
            false,
            (base_pow_difficulty + 1).min(5),
        )
    } else {
        (RiskTier::Block, false, (base_pow_difficulty + 2).min(6))
    };

    EvaluationOutcome {
        score: combined,
        passed,
        risk_tier,
        recommended_difficulty,
        cluster_signature: compute_cluster_signature(features),
        shadow_score: shadow_prob,
        reasons,
    }
}
