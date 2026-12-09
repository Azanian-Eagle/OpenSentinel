use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Maximum bounded entries kept per local map to prevent unbounded memory exhaustion under DoS.
const MAX_LOCAL_ENTRIES: usize = 50_000;

/// Shared state store supporting Redis/Valkey across Kubernetes replicas with automatic
/// bounded in-memory fallback when `REDIS_URL` is unset or temporarily unreachable.
pub struct StateStore {
    redis_addr: Option<RedisEndpoint>,
    rate_limits: Mutex<HashMap<String, (u32, i64)>>,
    single_use: Mutex<HashMap<String, i64>>,
    threat_sigs: Mutex<HashMap<String, (f64, i64)>>,
}

#[derive(Clone, Debug)]
struct RedisEndpoint {
    host_port: String,
    password: Option<String>,
}

impl RedisEndpoint {
    fn parse(url: &str) -> Option<Self> {
        let trimmed = url.trim();
        let stripped = trimmed
            .strip_prefix("redis://")
            .or_else(|| trimmed.strip_prefix("valkey://"))?;
        let without_db = stripped.split('/').next().unwrap_or(stripped);
        let (password, host_port) = if let Some((auth, hp)) = without_db.rsplit_once('@') {
            let pass = auth.split_once(':').map(|(_, p)| p).unwrap_or(auth);
            (
                if pass.is_empty() {
                    None
                } else {
                    Some(pass.to_string())
                },
                hp.to_string(),
            )
        } else {
            (None, without_db.to_string())
        };

        if host_port.is_empty() {
            return None;
        }
        let host_port = if host_port.contains(':') {
            host_port
        } else {
            format!("{}:6379", host_port)
        };
        Some(Self {
            host_port,
            password,
        })
    }
}

impl StateStore {
    pub fn from_env() -> Self {
        let redis_addr = std::env::var("REDIS_URL")
            .ok()
            .and_then(|u| RedisEndpoint::parse(&u));
        if let Some(ref ep) = redis_addr {
            log::info!(
                "{{\"event\":\"state_store_init\",\"backend\":\"redis\",\"endpoint\":\"{}\"}}",
                ep.host_port
            );
        } else {
            log::info!("{{\"event\":\"state_store_init\",\"backend\":\"memory_bounded\"}}");
        }
        Self {
            redis_addr,
            rate_limits: Mutex::new(HashMap::new()),
            single_use: Mutex::new(HashMap::new()),
            threat_sigs: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub fn new_in_memory() -> Self {
        Self {
            redis_addr: None,
            rate_limits: Mutex::new(HashMap::new()),
            single_use: Mutex::new(HashMap::new()),
            threat_sigs: Mutex::new(HashMap::new()),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        if self.redis_addr.is_some() {
            "redis"
        } else {
            "memory"
        }
    }

    /// Checks and increments a rate limit counter. Returns `Ok(current_count)` if allowed,
    /// or `Err(current_count)` if limit exceeded.
    pub async fn check_rate_limit(
        &self,
        key: &str,
        max_requests: u32,
        window_ms: i64,
        now_ms: i64,
    ) -> Result<u32, u32> {
        if let Some(ref ep) = self.redis_addr {
            let redis_key = format!("os:rl:{}", key);
            if let Ok(count) = redis_incr_with_ttl(ep, &redis_key, window_ms).await {
                return if count > max_requests as i64 {
                    Err(count as u32)
                } else {
                    Ok(count as u32)
                };
            }
        }

        let mut map = lock_recover(&self.rate_limits);
        if map.len() >= MAX_LOCAL_ENTRIES {
            let cutoff = now_ms.saturating_sub(window_ms);
            map.retain(|_, (_, start)| *start >= cutoff);
            if map.len() >= MAX_LOCAL_ENTRIES {
                map.clear();
            }
        }

        let entry = map.entry(key.to_string()).or_insert((0, now_ms));
        if now_ms - entry.1 >= window_ms {
            *entry = (0, now_ms);
        }
        if entry.0 >= max_requests {
            return Err(entry.0);
        }
        entry.0 += 1;
        Ok(entry.0)
    }

    /// Atomically marks a single-use key (`challenge_id`, `pow_nonce`, `jwt_jti`, `intel_sig`)
    /// as consumed. Returns `true` if newly consumed, `false` if already seen (replay).
    pub async fn consume_single_use(
        &self,
        namespace: &str,
        id: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> bool {
        let composite = format!("os:{}:{}", namespace, id);
        if let Some(ref ep) = self.redis_addr {
            if let Ok(acquired) = redis_set_nx_px(ep, &composite, "1", ttl_ms).await {
                return acquired;
            }
        }

        let mut map = lock_recover(&self.single_use);
        if map.len() >= MAX_LOCAL_ENTRIES {
            map.retain(|_, exp| *exp > now_ms);
            if map.len() >= MAX_LOCAL_ENTRIES {
                // Evict oldest quarter deterministically to bound memory
                let to_remove: Vec<String> = map.keys().take(MAX_LOCAL_ENTRIES / 4).cloned().collect();
                for k in to_remove {
                    map.remove(&k);
                }
            }
        }

        if let Some(&exp) = map.get(&composite) {
            if exp > now_ms {
                return false;
            }
        }
        map.insert(composite, now_ms.saturating_add(ttl_ms));
        true
    }

    /// Stores a federated threat signature with its severity score so real-time scoring
    /// can penalise matching bot clusters across the federated network.
    pub async fn record_threat_signature(
        &self,
        signature: &str,
        bot_confidence: f64,
        ttl_ms: i64,
        now_ms: i64,
    ) {
        let redis_key = format!("os:threat:{}", signature);
        if let Some(ref ep) = self.redis_addr {
            let _ = redis_set_px(ep, &redis_key, &format!("{:.4}", bot_confidence), ttl_ms).await;
        }

        let mut map = lock_recover(&self.threat_sigs);
        if map.len() >= MAX_LOCAL_ENTRIES {
            map.retain(|_, (_, exp)| *exp > now_ms);
        }
        map.insert(
            signature.to_string(),
            (bot_confidence.clamp(0.0, 1.0), now_ms.saturating_add(ttl_ms)),
        );
    }

    /// Looks up an active federated threat penalty in `[0.0, 0.35]` for a behavioural cluster hash.
    pub async fn lookup_threat_penalty(&self, signature: &str, now_ms: i64) -> f64 {
        {
            let map = lock_recover(&self.threat_sigs);
            if let Some(&(conf, exp)) = map.get(signature) {
                if exp > now_ms {
                    return (conf * 0.35).clamp(0.0, 0.35);
                }
            }
        }

        if let Some(ref ep) = self.redis_addr {
            let redis_key = format!("os:threat:{}", signature);
            if let Ok(Some(val)) = redis_get(ep, &redis_key).await {
                if let Ok(conf) = val.parse::<f64>() {
                    return (conf * 0.35).clamp(0.0, 0.35);
                }
            }
        }

        0.0
    }
}

/// Safe mutex lock recovery so a panic in one worker thread never poisons global state.
pub fn lock_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            log::error!("Recovering from poisoned mutex");
            poisoned.into_inner()
        }
    }
}

// --- Minimal Async RESP2 Redis/Valkey Client over tokio::net::TcpStream ---

async fn connect_redis(ep: &RedisEndpoint) -> Result<BufReader<TcpStream>, std::io::Error> {
    let stream = tokio::time::timeout(
        Duration::from_millis(400),
        TcpStream::connect(&ep.host_port),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Redis connect timeout"))??;
    let mut reader = BufReader::new(stream);
    if let Some(ref pass) = ep.password {
        let auth_cmd = encode_resp(&["AUTH", pass]);
        reader.get_mut().write_all(&auth_cmd).await?;
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        if !line.starts_with("+OK") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Redis AUTH failed",
            ));
        }
    }
    Ok(reader)
}

fn encode_resp(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n{}\r\n", arg.len(), arg).as_bytes());
    }
    out
}

async fn redis_incr_with_ttl(
    ep: &RedisEndpoint,
    key: &str,
    ttl_ms: i64,
) -> Result<i64, std::io::Error> {
    let mut conn = connect_redis(ep).await?;
    conn.get_mut().write_all(&encode_resp(&["INCR", key])).await?;
    let mut line = String::new();
    conn.read_line(&mut line).await?;
    let count: i64 = line
        .trim()
        .strip_prefix(':')
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid INCR reply"))?;

    if count == 1 {
        let ttl_str = ttl_ms.max(1000).to_string();
        conn.get_mut()
            .write_all(&encode_resp(&["PEXPIRE", key, &ttl_str]))
            .await?;
        let mut ignore = String::new();
        let _ = conn.read_line(&mut ignore).await;
    }
    Ok(count)
}

async fn redis_set_nx_px(
    ep: &RedisEndpoint,
    key: &str,
    val: &str,
    ttl_ms: i64,
) -> Result<bool, std::io::Error> {
    let mut conn = connect_redis(ep).await?;
    let ttl_str = ttl_ms.max(1000).to_string();
    conn.get_mut()
        .write_all(&encode_resp(&["SET", key, val, "PX", &ttl_str, "NX"]))
        .await?;
    let mut line = String::new();
    conn.read_line(&mut line).await?;
    Ok(line.starts_with("+OK"))
}

async fn redis_set_px(
    ep: &RedisEndpoint,
    key: &str,
    val: &str,
    ttl_ms: i64,
) -> Result<(), std::io::Error> {
    let mut conn = connect_redis(ep).await?;
    let ttl_str = ttl_ms.max(1000).to_string();
    conn.get_mut()
        .write_all(&encode_resp(&["SET", key, val, "PX", &ttl_str]))
        .await?;
    let mut line = String::new();
    conn.read_line(&mut line).await?;
    Ok(())
}

async fn redis_get(ep: &RedisEndpoint, key: &str) -> Result<Option<String>, std::io::Error> {
    let mut conn = connect_redis(ep).await?;
    conn.get_mut().write_all(&encode_resp(&["GET", key])).await?;
    let mut header = String::new();
    conn.read_line(&mut header).await?;
    if header.starts_with("$-1") {
        return Ok(None);
    }
    if header.starts_with('$') {
        let mut val = String::new();
        conn.read_line(&mut val).await?;
        return Ok(Some(val.trim_end_matches(['\r', '\n']).to_string()));
    }
    Ok(None)
}
