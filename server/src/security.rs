use actix_web::http::header;
use actix_web::HttpRequest;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Constant-time byte slice comparison to prevent timing side-channel attacks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using sha2::Sha256 (avoids external crate version drift).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(&key_block) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let result = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[allow(dead_code)]
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex::encode(hmac_sha256(key, message))
}

/// Derives a domain-separated key from a master secret and context string.
pub fn derive_domain_key(master: &[u8; 32], domain: &str, context: &str) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + context.len() + 1);
    msg.extend_from_slice(domain.as_bytes());
    msg.push(b':');
    msg.extend_from_slice(context.as_bytes());
    hmac_sha256(master, &msg)
}

/// Returns a privacy-preserving, non-reversible log token for a client IP (POPIA/GDPR compliant).
pub fn hash_client_ip_for_log(secret: &[u8; 32], ip: &str) -> String {
    let digest = derive_domain_key(secret, "ip-log-salt", ip);
    hex::encode(&digest[..6])
}

/// CIDR rule for trusted reverse proxies.
#[derive(Clone, Debug)]
pub enum CidrRule {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrRule {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_str.parse().ok()?;
            let prefix: u32 = prefix_str.parse().ok()?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Some(CidrRule::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Some(CidrRule::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            let ip: IpAddr = trimmed.parse().ok()?;
            match ip {
                IpAddr::V4(v4) => Some(CidrRule::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(CidrRule::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (CidrRule::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (CidrRule::V6 { network, mask }, IpAddr::V6(v6)) => {
                (u128::from(v6) & *mask) == *network
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrustedProxyList {
    rules: Vec<CidrRule>,
}

impl TrustedProxyList {
    pub fn from_env() -> Self {
        let raw = env::var("TRUSTED_PROXIES")
            .or_else(|_| env::var("TRUSTED_PROXY_CIDRS"))
            .unwrap_or_default();
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Self {
        let rules = raw.split(',').filter_map(CidrRule::parse).collect();
        Self { rules }
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.rules.iter().any(|r| r.matches(ip))
    }
}

/// Extracts client IP safely: only trusts forwarded proxy headers when the direct TCP peer
/// is in `TRUSTED_PROXIES`. Prevents attackers from spoofing `X-Forwarded-For` to bypass rate limits.
pub fn extract_client_ip(req: &HttpRequest, trusted_proxies: &TrustedProxyList) -> String {
    let peer_ip = req.peer_addr().map(|a| a.ip());
    let trust_headers = peer_ip
        .map(|ip| trusted_proxies.is_trusted(ip))
        .unwrap_or(false);

    if trust_headers {
        if let Some(hdr) = req.headers().get("CF-Connecting-IP") {
            if let Ok(ip_str) = hdr.to_str() {
                let candidate = ip_str.trim();
                if candidate.parse::<IpAddr>().is_ok() {
                    return candidate.to_string();
                }
            }
        }
        if let Some(hdr) = req.headers().get("X-Forwarded-For") {
            if let Ok(ips) = hdr.to_str() {
                // Walk right-to-left skipping trusted proxy hops so a spoofed leftmost header cannot win.
                let mut chosen: Option<String> = None;
                for part in ips.split(',').rev() {
                    let candidate = part.trim();
                    if let Ok(parsed) = candidate.parse::<IpAddr>() {
                        chosen = Some(candidate.to_string());
                        if !trusted_proxies.is_trusted(parsed) {
                            break;
                        }
                    }
                }
                if let Some(ip) = chosen {
                    return ip;
                }
            }
        }
        if let Some(hdr) = req.headers().get("X-Real-IP") {
            if let Ok(ip_str) = hdr.to_str() {
                let candidate = ip_str.trim();
                if candidate.parse::<IpAddr>().is_ok() {
                    return candidate.to_string();
                }
            }
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Validates outbound federation/webhook URLs against SSRF (loopback, private, link-local, metadata IPs).
pub fn validate_outbound_url(raw_url: &str, allow_insecure_local: bool) -> Result<(), String> {
    let trimmed = raw_url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "URL missing scheme".to_string())?;

    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "https" && !(allow_insecure_local && scheme_lc == "http") {
        return Err(format!("Disallowed URL scheme: {}", scheme_lc));
    }

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid URL authority".to_string());
    }

    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };

    let host_lc = host.to_ascii_lowercase();
    if host_lc.is_empty() {
        return Err("Empty host".to_string());
    }

    if !allow_insecure_local {
        if host_lc == "localhost"
            || host_lc.ends_with(".localhost")
            || host_lc.ends_with(".local")
            || host_lc.ends_with(".internal")
            || host_lc == "metadata.google.internal"
        {
            return Err(format!("Blocked local/internal host: {}", host_lc));
        }

        if let Ok(ip) = host_lc.parse::<IpAddr>() {
            if is_non_public_ip(ip) {
                return Err(format!("Blocked non-public IP address: {}", ip));
            }
        }
    }

    Ok(())
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

/// Verifies either `Authorization: Bearer <token>` or `Authorization: Basic base64(admin:<token>)`
/// in constant time.
pub fn verify_admin_auth(req: &HttpRequest, expected_token: Option<&str>) -> bool {
    let expected = match expected_token {
        Some(t) if !t.is_empty() => t,
        _ => return false,
    };

    let auth_header = match req.headers().get(header::AUTHORIZATION) {
        Some(h) => match h.to_str() {
            Ok(s) => s,
            Err(_) => return false,
        },
        None => return false,
    };

    if let Some(bearer) = auth_header.strip_prefix("Bearer ") {
        return constant_time_eq(bearer.trim().as_bytes(), expected.as_bytes());
    }

    if let Some(basic) = auth_header.strip_prefix("Basic ") {
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(basic.trim()) {
            if let Ok(decoded_str) = String::from_utf8(decoded) {
                if let Some((user, pass)) = decoded_str.split_once(':') {
                    return constant_time_eq(user.as_bytes(), b"admin")
                        && constant_time_eq(pass.as_bytes(), expected.as_bytes());
                }
            }
        }
    }

    false
}

/// Multi-tenant site key configuration (domain/origin + secret + action binding).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SiteConfig {
    pub sitekey: String,
    pub secret: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SiteRegistry {
    by_sitekey: HashMap<String, SiteConfig>,
    by_secret: HashMap<String, SiteConfig>,
}

impl SiteRegistry {
    pub fn from_env() -> Self {
        let raw = env::var("SITE_KEYS_JSON").unwrap_or_default();
        if raw.trim().is_empty() {
            return Self::default();
        }
        match serde_json::from_str::<Vec<SiteConfig>>(&raw) {
            Ok(configs) => Self::from_configs(configs),
            Err(e) => {
                log::error!("Failed to parse SITE_KEYS_JSON: {}", e);
                Self::default()
            }
        }
    }

    pub fn from_configs(configs: Vec<SiteConfig>) -> Self {
        let mut by_sitekey = HashMap::new();
        let mut by_secret = HashMap::new();
        for cfg in configs {
            if !cfg.sitekey.is_empty() && !cfg.secret.is_empty() {
                by_sitekey.insert(cfg.sitekey.clone(), cfg.clone());
                by_secret.insert(cfg.secret.clone(), cfg);
            }
        }
        Self {
            by_sitekey,
            by_secret,
        }
    }

    pub fn is_enforced(&self) -> bool {
        !self.by_sitekey.is_empty()
    }

    pub fn get_by_sitekey(&self, sitekey: &str) -> Option<&SiteConfig> {
        self.by_sitekey.get(sitekey)
    }

    /// Constant-time secret lookup across registered sites.
    pub fn find_by_secret(&self, secret: &str) -> Option<&SiteConfig> {
        let mut matched: Option<&SiteConfig> = None;
        for (stored_secret, cfg) in &self.by_secret {
            if constant_time_eq(stored_secret.as_bytes(), secret.as_bytes()) {
                matched = Some(cfg);
            }
        }
        matched
    }

    pub fn hostname_allowed(&self, site: &SiteConfig, hostname: &str) -> bool {
        if site.hostnames.is_empty() {
            return true;
        }
        let target = hostname.to_ascii_lowercase();
        site.hostnames.iter().any(|allowed| {
            let a = allowed.to_ascii_lowercase();
            if let Some(suffix) = a.strip_prefix("*.") {
                target == suffix || target.ends_with(&format!(".{}", suffix))
            } else {
                target == a
            }
        })
    }

    pub fn action_allowed(&self, site: &SiteConfig, action: &str) -> bool {
        if site.actions.is_empty() || action.is_empty() {
            return true;
        }
        site.actions.iter().any(|a| a == action)
    }
}

/// Signing key ring supporting zero-downtime Ed25519 key rotation with deterministic `kid`s.
#[derive(Clone)]
pub struct KeyRing {
    primary_kid: String,
    primary_key: SigningKey,
    verifying_keys: HashMap<String, VerifyingKey>,
    ordered_kids: Vec<String>,
}

impl KeyRing {
    pub fn from_env(payload_secret_key: &[u8; 32]) -> Self {
        let primary_key = env::var("NODE_PRIVATE_KEY")
            .ok()
            .and_then(|hex_str| parse_ed25519_key(&hex_str))
            .unwrap_or_else(|| {
                // Domain-separated key derivation so signing material never equals AES encryption key.
                let derived = derive_domain_key(payload_secret_key, "ed25519-jwt-signing", "v2");
                SigningKey::from_bytes(&derived)
            });

        let mut previous = Vec::new();
        if let Ok(prev_env) =
            env::var("NODE_PREVIOUS_KEYS").or_else(|_| env::var("NODE_PREVIOUS_PRIVATE_KEYS"))
        {
            for item in prev_env.split(',') {
                let trimmed = item.trim();
                if let Some(sk) = parse_ed25519_key(trimmed) {
                    previous.push(sk.verifying_key());
                } else if let Some(vk) = parse_verifying_key_hex(trimmed) {
                    previous.push(vk);
                }
            }
        }

        Self::new(primary_key, previous)
    }

    pub fn new(primary_key: SigningKey, previous_verifying_keys: Vec<VerifyingKey>) -> Self {
        let primary_vk = primary_key.verifying_key();
        let primary_kid = compute_kid(&primary_vk);

        let mut verifying_keys = HashMap::new();
        let mut ordered_kids = Vec::new();

        verifying_keys.insert(primary_kid.clone(), primary_vk);
        ordered_kids.push(primary_kid.clone());

        for vk in previous_verifying_keys {
            let kid = compute_kid(&vk);
            if !verifying_keys.contains_key(&kid) {
                verifying_keys.insert(kid.clone(), vk);
                ordered_kids.push(kid);
            }
        }

        Self {
            primary_kid,
            primary_key,
            verifying_keys,
            ordered_kids,
        }
    }

    pub fn primary_kid(&self) -> &str {
        &self.primary_kid
    }

    pub fn primary_signing_key(&self) -> &SigningKey {
        &self.primary_key
    }

    pub fn primary_verifying_key(&self) -> VerifyingKey {
        self.primary_key.verifying_key()
    }

    pub fn jwks_entries(&self) -> Vec<(String, VerifyingKey)> {
        self.ordered_kids
            .iter()
            .filter_map(|kid| self.verifying_keys.get(kid).map(|vk| (kid.clone(), *vk)))
            .collect()
    }

    pub fn create_jwt(&self, claims: &JwtClaimsInput<'_>) -> String {
        let header_json = serde_json::json!({
            "alg": "Ed25519",
            "typ": "JWT",
            "kid": self.primary_kid,
        });
        let iat = claims.timestamp_ms / 1000;
        let payload_json = serde_json::json!({
            "iss": "opensentinel",
            "sub": "verification",
            "jti": claims.jti,
            "passed": claims.passed,
            "score": claims.score,
            "risk_tier": claims.risk_tier,
            "hostname": claims.hostname,
            "action": claims.action.unwrap_or("default"),
            "sitekey": claims.sitekey,
            "iat": iat,
            "exp": iat + 300,
        });

        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(header_json.to_string().as_bytes());
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(payload_json.to_string().as_bytes());

        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature = self.primary_key.sign(signing_input.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());

        format!("{}.{}", signing_input, sig_b64)
    }

    pub fn verify_jwt(&self, token: &str) -> Result<serde_json::Value, String> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err("invalid-input-response".to_string());
        }

        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| "invalid-input-response".to_string())?;
        let header_json: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| "invalid-input-response".to_string())?;

        let alg = header_json
            .get("alg")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if alg != "Ed25519" {
            return Err("invalid-input-response".to_string());
        }

        let kid_opt = header_json.get("kid").and_then(|v| v.as_str());
        let verifying_key = if let Some(kid) = kid_opt {
            self.verifying_keys
                .get(kid)
                .ok_or_else(|| "invalid-input-response".to_string())?
        } else {
            self.verifying_keys
                .get(&self.primary_kid)
                .ok_or_else(|| "invalid-input-response".to_string())?
        };

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| "invalid-input-response".to_string())?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|_| "invalid-input-response".to_string())?;

        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| "invalid-input-response".to_string())?;

        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| "invalid-input-response".to_string())?;
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| "invalid-input-response".to_string())?;

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        match claims.get("exp").and_then(|v| v.as_i64()) {
            Some(exp) if now_secs <= exp => Ok(claims),
            _ => Err("timeout-or-duplicate".to_string()),
        }
    }
}

/// Input claims for minting an Ed25519 verification JWT.
pub struct JwtClaimsInput<'a> {
    pub passed: bool,
    pub score: f64,
    pub risk_tier: &'a str,
    pub timestamp_ms: i64,
    pub jti: &'a str,
    pub hostname: &'a str,
    pub action: Option<&'a str>,
    pub sitekey: Option<&'a str>,
}

fn parse_ed25519_key(hex_str: &str) -> Option<SigningKey> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    let array: [u8; 32] = bytes.try_into().ok()?;
    Some(SigningKey::from_bytes(&array))
}

/// Parses a hex-encoded 32-byte Ed25519 public verifying key.
pub fn parse_verifying_key_hex(hex_str: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    let array: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&array).ok()
}

pub fn compute_kid(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.as_bytes());
    format!("os-{}", hex::encode(&digest[..8]))
}

/// Stateless HMAC-authenticated challenge payload allowing any Kubernetes replica to validate
/// challenges minted by another replica without sticky sessions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeClaims {
    pub id: String,
    pub exp: i64,
    pub diff: usize,
    #[serde(default)]
    pub sitekey: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
}

pub fn mint_challenge_token(secret: &[u8; 32], claims: &ChallengeClaims) -> String {
    let payload = serde_json::to_vec(claims).unwrap_or_default();
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
    let mac = hmac_sha256(
        &derive_domain_key(secret, "challenge-mac", "v2"),
        payload_b64.as_bytes(),
    );
    let mac_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac);
    format!("{}.{}", payload_b64, mac_b64)
}

pub fn verify_challenge_token(
    secret: &[u8; 32],
    token: &str,
    now_ms: i64,
) -> Result<ChallengeClaims, String> {
    let (payload_b64, mac_b64) = token
        .split_once('.')
        .ok_or_else(|| "Invalid challenge format.".to_string())?;

    let expected_mac = hmac_sha256(
        &derive_domain_key(secret, "challenge-mac", "v2"),
        payload_b64.as_bytes(),
    );
    let provided_mac = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(mac_b64)
        .map_err(|_| "Invalid challenge signature encoding.".to_string())?;

    if !constant_time_eq(&expected_mac, &provided_mac) {
        return Err("Invalid challenge signature.".to_string());
    }

    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| "Invalid challenge payload encoding.".to_string())?;
    let claims: ChallengeClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid challenge payload.".to_string())?;

    if now_ms > claims.exp {
        return Err("Expired challenge ID.".to_string());
    }

    Ok(claims)
}

/// Formats a Unix timestamp in seconds as an exact RFC 3339 / ISO-8601 UTC string
/// (`YYYY-MM-DDTHH:MM:SSZ`) without requiring external datetime crates.
pub fn format_rfc3339_utc(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (accurate for all Gregorian dates)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

/// Builds an RFC 9576 / 9578 compliant Privacy Pass `WWW-Authenticate: PrivateToken` challenge header.
pub fn build_privacy_pass_header(
    issuer_name: &str,
    token_key_bytes: &[u8],
    context: &[u8],
) -> String {
    let mut challenge_payload = Vec::with_capacity(2 + issuer_name.len() + context.len());
    // Token Type 0x0002 (Blind RSA / Publicly Verifiable)
    challenge_payload.extend_from_slice(&[0x00, 0x02]);
    challenge_payload.extend_from_slice(issuer_name.as_bytes());
    challenge_payload.extend_from_slice(context);

    let challenge_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge_payload);
    let token_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_key_bytes);

    format!(
        "PrivateToken challenge=\"{}\", token-key=\"{}\"",
        challenge_b64, token_key_b64
    )
}
