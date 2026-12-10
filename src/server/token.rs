use std::{
    collections::BTreeMap,
    fmt,
    path::Path,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use fips204::{
    ml_dsa_65::{self, KG, PK_LEN, PrivateKey, PublicKey, SIG_LEN, SK_LEN},
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use glob::{MatchOptions, Pattern};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SERVWORKS_CLAIM_NAMESPACE: &str = "https://jwt.servworks.dev/v1";

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAlg {
    Hs512,
    MlDsa65,
    Hs256,
}

impl TokenAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hs512 => "HS512",
            Self::MlDsa65 => "ML-DSA-65",
            Self::Hs256 => "HS256",
        }
    }
}

impl fmt::Display for TokenAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TokenAlg {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "hs512" => Ok(Self::Hs512),
            "mldsa65" | "ml-dsa-65" => Ok(Self::MlDsa65),
            "hs256" => Ok(Self::Hs256),
            _ => bail!("unsupported token algorithm {value:?}; expected hs512, mldsa65, or hs256"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BucketPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub admin: bool,
}

impl BucketPermissions {
    pub fn any(&self) -> bool {
        self.read || self.write || self.delete || self.admin
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
        self.admin |= other.admin;
    }

    pub fn effective_read(&self) -> bool {
        self.read || self.admin
    }

    pub fn effective_write(&self) -> bool {
        self.write || self.admin
    }

    pub fn effective_delete(&self) -> bool {
        self.delete || self.admin
    }

    pub fn is_subset_of(&self, cap: &Self) -> bool {
        (!self.read || cap.effective_read())
            && (!self.write || cap.effective_write())
            && (!self.delete || cap.effective_delete())
            && (!self.admin || cap.admin)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrefixPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
}

impl PrefixPermissions {
    pub fn any(&self) -> bool {
        self.read || self.write || self.delete
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SiloAccess {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create_bucket: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, BucketPermissions>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prefixes: BTreeMap<String, PrefixPermissions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServworksClaims {
    #[serde(default)]
    pub admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silo: Option<SiloAccess>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(value) => value == expected,
            Self::Many(values) => values.iter().any(|value| value == expected),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3Permission {
    Read,
    Write,
    Delete,
    BucketAdmin,
    CreateBucket,
}

#[derive(Debug, Clone)]
pub struct Claims {
    pub sub: String,
    pub exp: u64,
    pub iat: u64,
    pub nbf: u64,
    pub iss: Option<String>,
    pub aud: Option<Audience>,
    pub jti: String,
    pub admin: bool,
    pub access: SiloAccess,
}

fn glob_matches(pattern: &str, value: &str, literal_slash: bool) -> bool {
    Pattern::new(pattern).is_ok_and(|p| {
        p.matches_with(
            value,
            MatchOptions {
                case_sensitive: true,
                require_literal_separator: literal_slash,
                require_literal_leading_dot: false,
            },
        )
    })
}

impl SiloAccess {
    pub fn bucket_permissions(&self, bucket: &str) -> BucketPermissions {
        let mut merged = BucketPermissions::default();
        for (pattern, perms) in &self.buckets {
            if glob_matches(pattern, bucket, true) {
                merged.merge_or(perms);
            }
        }
        merged
    }

    pub fn prefix_permissions(&self, bucket: &str, key: &str) -> PrefixPermissions {
        let full = format!("{bucket}/{key}");
        let mut merged = PrefixPermissions::default();
        for (pattern, perms) in &self.prefixes {
            if glob_matches(pattern, &full, false) {
                merged.merge_or(perms);
            }
        }
        merged
    }

    pub fn allows(&self, admin: bool, bucket: &str, key: Option<&str>, perm: S3Permission) -> bool {
        if admin {
            return true;
        }
        let bp = self.bucket_permissions(bucket);
        match perm {
            S3Permission::CreateBucket => self.create_bucket || bp.admin,
            S3Permission::BucketAdmin => bp.admin,
            S3Permission::Read => {
                if bp.effective_read() {
                    return true;
                }
                if let Some(k) = key {
                    return self.prefix_permissions(bucket, k).read;
                }
                self.has_prefix_grant_in_bucket(bucket, |p| p.read)
            }
            S3Permission::Write => {
                if bp.effective_write() {
                    return true;
                }
                if let Some(k) = key {
                    return self.prefix_permissions(bucket, k).write;
                }
                false
            }
            S3Permission::Delete => {
                if bp.effective_delete() {
                    return true;
                }
                if let Some(k) = key {
                    return self.prefix_permissions(bucket, k).delete;
                }
                false
            }
        }
    }

    pub fn has_any_bucket_access(&self, admin: bool, bucket: &str) -> bool {
        if admin {
            return true;
        }
        if self.bucket_permissions(bucket).any() {
            return true;
        }
        self.has_prefix_grant_in_bucket(bucket, |p| p.any())
    }

    fn has_prefix_grant_in_bucket(
        &self,
        bucket: &str,
        pred: impl Fn(&PrefixPermissions) -> bool,
    ) -> bool {
        for (pattern, perms) in &self.prefixes {
            if !pred(perms) {
                continue;
            }
            if let Some((bucket_pat, _)) = pattern.split_once('/')
                && glob_matches(bucket_pat, bucket, true)
            {
                return true;
            }
        }
        false
    }

    /// Checks whether every permission in `requested` is within `self` (when `caller_admin` is false).
    pub fn subsumes(&self, caller_admin: bool, requested: &SiloAccess) -> bool {
        if caller_admin {
            return true;
        }
        if requested.create_bucket && !self.create_bucket {
            return false;
        }
        for (req_pat, req_perms) in &requested.buckets {
            if !req_perms.any() {
                continue;
            }
            let cap = self.bucket_permissions_for_pattern(req_pat);
            if !req_perms.is_subset_of(&cap) {
                return false;
            }
        }
        for (req_pat, req_perms) in &requested.prefixes {
            if !req_perms.any() {
                continue;
            }
            let mut cap = PrefixPermissions::default();
            if let Some((b, _)) = req_pat.split_once('/') {
                let bp = self.bucket_permissions_for_pattern(b);
                cap.read |= bp.effective_read();
                cap.write |= bp.effective_write();
                cap.delete |= bp.effective_delete();
            }
            for (pat, perms) in &self.prefixes {
                if pattern_covers(pat, req_pat) {
                    cap.merge_or(perms);
                }
            }
            if (req_perms.read && !cap.read)
                || (req_perms.write && !cap.write)
                || (req_perms.delete && !cap.delete)
            {
                return false;
            }
        }
        true
    }

    fn bucket_permissions_for_pattern(&self, requested_pat: &str) -> BucketPermissions {
        let mut merged = BucketPermissions::default();
        for (pat, perms) in &self.buckets {
            if pattern_covers(pat, requested_pat) {
                merged.merge_or(perms);
            }
        }
        merged
    }
}

fn pattern_covers(holder: &str, requested: &str) -> bool {
    if holder == "*" || holder == requested {
        return true;
    }
    if let Some(prefix) = holder.strip_suffix('*')
        && !prefix.contains(['*', '?', '['])
        && requested.starts_with(prefix)
    {
        return true;
    }
    !requested.contains(['*', '?', '[']) && glob_matches(holder, requested, false)
}

#[derive(Serialize)]
struct JwsHeader<'a> {
    typ: &'static str,
    alg: &'a str,
}

#[derive(Deserialize)]
struct RawJwsHeader {
    alg: String,
}

#[derive(Serialize)]
struct WireServworks<'a> {
    admin: bool,
    silo: &'a SiloAccess,
}

#[derive(Serialize)]
struct WireClaims<'a> {
    sub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<&'a Audience>,
    iat: u64,
    nbf: u64,
    exp: u64,
    jti: &'a str,
    #[serde(rename = "https://jwt.servworks.dev/v1")]
    servworks: WireServworks<'a>,
}

#[derive(Deserialize)]
struct RawClaims {
    sub: Option<String>,
    iss: Option<String>,
    aud: Option<Audience>,
    iat: Option<u64>,
    nbf: Option<u64>,
    exp: Option<u64>,
    jti: Option<String>,
    #[serde(rename = "https://jwt.servworks.dev/v1")]
    servworks: Option<ServworksClaims>,
}

#[derive(Clone)]
pub struct TokenVerifier {
    hs512: Option<Arc<Zeroizing<Vec<u8>>>>,
    mldsa65_sk: Option<Arc<PrivateKey>>,
    mldsa65_pk: Option<Arc<PublicKey>>,
    hs256: Option<Arc<Zeroizing<Vec<u8>>>>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("hs512", &self.hs512.is_some())
            .field("mldsa65_sk", &self.mldsa65_sk.is_some())
            .field("mldsa65_pk", &self.mldsa65_pk.is_some())
            .field("hs256", &self.hs256.is_some())
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

impl TokenVerifier {
    pub fn from_materials(
        hs512: Option<Vec<u8>>,
        mldsa65_sk: Option<PrivateKey>,
        mldsa65_pk: Option<PublicKey>,
        hs256: Option<Vec<u8>>,
        issuer: Option<String>,
        audience: Option<String>,
    ) -> Result<Self> {
        if let Some(ref key) = hs512 {
            ensure!(key.len() >= 64, "HS512 secret must be at least 64 bytes");
        }
        if let Some(ref key) = hs256 {
            ensure!(key.len() >= 32, "HS256 secret must be at least 32 bytes");
        }
        let derived_pk = match (mldsa65_pk, &mldsa65_sk) {
            (Some(pk), _) => Some(pk),
            (None, Some(sk)) => Some(sk.get_public_key()),
            (None, None) => None,
        };
        Ok(Self {
            hs512: hs512.map(|k| Arc::new(Zeroizing::new(k))),
            mldsa65_sk: mldsa65_sk.map(Arc::new),
            mldsa65_pk: derived_pk.map(Arc::new),
            hs256: hs256.map(|k| Arc::new(Zeroizing::new(k))),
            issuer,
            audience,
        })
    }

    pub fn has_any_verifier(&self) -> bool {
        self.hs512.is_some() || self.mldsa65_pk.is_some() || self.hs256.is_some()
    }

    pub fn default_signing_alg(&self) -> Result<TokenAlg> {
        if self.hs512.is_some() {
            Ok(TokenAlg::Hs512)
        } else if self.mldsa65_sk.is_some() {
            Ok(TokenAlg::MlDsa65)
        } else {
            bail!("no token signing key configured (need hs512-secret-file or mldsa65-secret-file)")
        }
    }

    pub fn issue(
        &self,
        sub: String,
        ttl: Duration,
        admin: bool,
        access: SiloAccess,
        alg: Option<TokenAlg>,
    ) -> Result<(String, Claims, TokenAlg)> {
        let now = unix_now();
        self.issue_at(sub, now, ttl, admin, access, alg)
    }

    pub fn issue_at(
        &self,
        sub: String,
        now: u64,
        ttl: Duration,
        admin: bool,
        access: SiloAccess,
        alg: Option<TokenAlg>,
    ) -> Result<(String, Claims, TokenAlg)> {
        ensure!(!sub.trim().is_empty(), "subject must be non-empty");
        let alg = match alg {
            Some(a) => a,
            None => self.default_signing_alg()?,
        };
        let exp = now
            .checked_add(ttl.as_secs())
            .ok_or_else(|| anyhow!("token expiry overflow"))?;
        let jti = Uuid::now_v7().to_string();
        let aud = self
            .audience
            .as_ref()
            .map(|a| Audience::Many(vec![a.clone()]));
        let claims = Claims {
            sub: sub.clone(),
            exp,
            iat: now,
            nbf: now,
            iss: self.issuer.clone(),
            aud: aud.clone(),
            jti: jti.clone(),
            admin,
            access: access.clone(),
        };

        let header = JwsHeader {
            typ: "JWT",
            alg: alg.as_str(),
        };
        let wire = WireClaims {
            sub: &claims.sub,
            iss: claims.iss.as_deref(),
            aud: claims.aud.as_ref(),
            iat: claims.iat,
            nbf: claims.nbf,
            exp: claims.exp,
            jti: &claims.jti,
            servworks: WireServworks {
                admin: claims.admin,
                silo: &claims.access,
            },
        };

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&wire)?);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let signature_bytes: Vec<u8> = match alg {
            TokenAlg::Hs512 => {
                let key = self
                    .hs512
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS512 signing key not configured"))?;
                let mut mac = HmacSha512::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                mac.finalize().into_bytes().to_vec()
            }
            TokenAlg::MlDsa65 => {
                let sk = self
                    .mldsa65_sk
                    .as_ref()
                    .ok_or_else(|| anyhow!("ML-DSA-65 signing key not configured"))?;
                let sig = sk
                    .try_sign(signing_input.as_bytes(), b"")
                    .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;
                sig.to_vec()
            }
            TokenAlg::Hs256 => {
                bail!("HS256 is verify-only; mint new tokens with HS512 or ML-DSA-65")
            }
        };

        let sig_b64 = URL_SAFE_NO_PAD.encode(signature_bytes);
        let encoded = format!("{signing_input}.{sig_b64}");
        Ok((encoded, claims, alg))
    }

    pub fn verify(&self, token: &str) -> Result<Claims> {
        self.verify_at(token, unix_now())
    }

    pub fn verify_at(&self, token: &str, now: u64) -> Result<Claims> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        let payload_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        let sig_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            bail!("malformed JWS segment structure");
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .context("decoding JWS header")?;
        let header: RawJwsHeader =
            serde_json::from_slice(&header_bytes).context("parsing JWS header")?;
        if header.alg.eq_ignore_ascii_case("none") {
            bail!("alg none is forbidden");
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .context("decoding JWS signature")?;
        if sig_bytes.is_empty() {
            bail!("empty JWS signature");
        }
        let signing_input = format!("{header_b64}.{payload_b64}");

        match header.alg.as_str() {
            "HS512" => {
                let key = self
                    .hs512
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS512 verifier not configured"))?;
                let mut mac = HmacSha512::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                let expected = mac.finalize().into_bytes();
                if sig_bytes.len() != expected.len()
                    || !bool::from(sig_bytes.as_slice().ct_eq(expected.as_slice()))
                {
                    bail!("invalid HS512 signature");
                }
            }
            "ML-DSA-65" => {
                let pk = self
                    .mldsa65_pk
                    .as_ref()
                    .ok_or_else(|| anyhow!("ML-DSA-65 verifier not configured"))?;
                let sig_arr: [u8; SIG_LEN] = sig_bytes
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
                if !pk.verify(signing_input.as_bytes(), &sig_arr, b"") {
                    bail!("invalid ML-DSA-65 signature");
                }
            }
            "HS256" => {
                let key = self
                    .hs256
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS256 verifier not configured"))?;
                let mut mac = HmacSha256::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                let expected = mac.finalize().into_bytes();
                if sig_bytes.len() != expected.len()
                    || !bool::from(sig_bytes.as_slice().ct_eq(expected.as_slice()))
                {
                    bail!("invalid HS256 signature");
                }
            }
            other => bail!("unsupported or unconfigured JWS alg {other:?}"),
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .context("decoding JWS payload")?;
        let raw: RawClaims =
            serde_json::from_slice(&payload_bytes).context("parsing JWS payload")?;

        let sub = raw
            .sub
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing or empty sub claim"))?;
        let exp = raw.exp.ok_or_else(|| anyhow!("missing exp claim"))?;
        ensure!(now < exp, "token expired");

        if raw.servworks.is_some() {
            let nbf = raw
                .nbf
                .ok_or_else(|| anyhow!("missing required nbf claim"))?;
            ensure!(nbf <= now, "token not yet valid (nbf)");
        } else if let Some(nbf) = raw.nbf {
            ensure!(nbf <= now, "token not yet valid (nbf)");
        }

        if let Some(expected_iss) = &self.issuer {
            let actual_iss = raw.iss.as_deref().ok_or_else(|| anyhow!("missing iss"))?;
            ensure!(actual_iss == expected_iss, "mismatched iss");
        }
        if let Some(expected_aud) = &self.audience {
            let actual_aud = raw.aud.as_ref().ok_or_else(|| anyhow!("missing aud"))?;
            ensure!(actual_aud.contains(expected_aud), "mismatched aud");
        }

        let sw = raw.servworks.unwrap_or_default();
        Ok(Claims {
            sub,
            exp,
            iat: raw.iat.unwrap_or(0),
            nbf: raw.nbf.unwrap_or(0),
            iss: raw.iss,
            aud: raw.aud,
            jti: raw.jti.unwrap_or_default(),
            admin: sw.admin,
            access: sw.silo.unwrap_or_default(),
        })
    }
}

pub fn load_hmac_key_file(path: &Path, min_bytes: usize) -> Result<Vec<u8>> {
    let raw =
        std::fs::read(path).with_context(|| format!("reading key file {}", path.display()))?;
    parse_hmac_key_bytes(&raw, min_bytes)
        .with_context(|| format!("parsing key file {}", path.display()))
}

pub fn parse_hmac_key_bytes(raw: &[u8], min_bytes: usize) -> Result<Vec<u8>> {
    if raw.len() >= min_bytes
        && !raw
            .iter()
            .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return Ok(raw.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = STANDARD.decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if trimmed.len() >= min_bytes {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }
    if raw.len() >= min_bytes {
        return Ok(raw.to_vec());
    }
    bail!("HMAC key must be at least {min_bytes} bytes")
}

pub fn load_mldsa65_secret_file(path: &Path) -> Result<PrivateKey> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading ML-DSA-65 secret {}", path.display()))?;
    parse_mldsa65_secret_bytes(&raw)
        .with_context(|| format!("parsing ML-DSA-65 secret {}", path.display()))
}

pub fn parse_mldsa65_secret_bytes(raw: &[u8]) -> Result<PrivateKey> {
    let bytes = decode_raw_or_b64url(raw, &[32, SK_LEN])?;
    if bytes.len() == 32 {
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid seed length"))?;
        let (_pk, sk) = KG::keygen_from_seed(&seed);
        return Ok(sk);
    }
    let arr: [u8; SK_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 secret key length"))?;
    PrivateKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-DSA-65 private key: {e}"))
}

pub fn load_mldsa65_pubkey_file(path: &Path) -> Result<PublicKey> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading ML-DSA-65 pubkey {}", path.display()))?;
    parse_mldsa65_pubkey_bytes(&raw)
        .with_context(|| format!("parsing ML-DSA-65 pubkey {}", path.display()))
}

pub fn parse_mldsa65_pubkey_bytes(raw: &[u8]) -> Result<PublicKey> {
    let bytes = decode_raw_or_b64url(raw, &[PK_LEN])?;
    let arr: [u8; PK_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 public key length"))?;
    PublicKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))
}

fn decode_raw_or_b64url(raw: &[u8], expected_lens: &[usize]) -> Result<Vec<u8>> {
    if expected_lens.contains(&raw.len()) {
        return Ok(raw.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = STANDARD.decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = hex::decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
    }
    bail!(
        "key material length {} did not match expected sizes {:?}",
        raw.len(),
        expected_lens
    )
}

pub fn generate_hs512_key_b64() -> String {
    let mut buf = [0u8; 64];
    rand::fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn generate_mldsa65_seed_and_pk_b64() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes();
    (
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(pk_bytes),
    )
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_HS512_KEY_HEX: &str = "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca";
    const GOLDEN_MLDSA65_SEED_HEX: &str =
        "424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5";
    const GOLDEN_MLDSA65_PK_B64: &str = "VT4FMHm_ozN5FdOdWIGRilravX0LHtLK0MjuL4QSxoPJVdtT-KB7ojMA-o7dDOz9HwXS9Ps2T_sU6jljeyHvTC2PEni23L27lLhKZzZOFmqKDeKMPlW5ysu_m2Kwn3Af7j81fgYPEPg6ZKOi-UnEJJdKcffQzlLl7qWYzY4aWICzEVdegaqoAP10fNTzQwE4n3Q31ETUlijM2g0SRL6m5GWjJoa2-9twVIfSGx7RS4tsdVL8yiLj_nTi3vvWE-vfW2ahk4diDdrQJOos-v392JCzCLRet9rehkLhPvGE2VN3qdfo4f_5-4OMZv5Xoc1iIj80T3L16WQM2omkfoar4wdFMsuGvGjoVFV2Eenm-RjC8Tt9Hb4-lTY6jKg5Goqc6iSd-TtgiZvYzn8waBmZJoXsTwAB-r22CiWVPfJ3xbeTODoEMl5qtzh36r0i762xgKwHB054hFyS0ZDQKjBXJXPKhu4Vpyg_uAu2WIxjdYSxRdfT4y4lAGn9FqWzZVIGgBxL-ymj1R-9rOYLHwbhyIXlk5-5in83nmscO7Hie9JYgxdQEH9Itx1npGX_Z5wRkkpkWKmMrIuLla5ckiMkE4c43GdA3y2LweKOmsW7uUA76KoqxQgGGE72hXIaVP3Ew_J5I3qAXx1LlrI_HS0mH7GMvzZmNoefaxEkgWgIbVU38Orw0CsQ9S9KT22PkndvVRU13wu-s5ZGzPHihHXFXxfruhjvmux3OdSzmWbje3zN2I7v-ibeIgaPfVuBwEs_Eskgf9aAObP9hHk46EzrN0liv5g7qogTGSU04Bv2oDT9OZ1nY85C7bSarZZqOqqA6tgDU75-SEyya7ftqjqfHrK9zVM8tgPgBHUl7r1x3dmvnF7zB_QVgnS6FyrwGv4VK65hEA6vTrO0qOkq-M0qr2KAuCf8uO1wxUEfchf8BkDOow9WTluJJYwd7vqnaN9DLLmlVjrA1nYMSqn1nX9K4eh7CYdjeeCa548nVwX2phLwd93mN2c8l_CH2-_iYZoLLB-DUaRwzLCSsc4pDTUFBG6viVG9h69ykvZrai_LL9XXhw2aMh4uJFkHDHm0D-Vb9FZNNaAjB5CpCi4GyBAk5iMfsn0rNh4L_VLRAr60hkesQK77rqVHzr1l442PrYJEZ5rMDOHS5wPu7jargE9qu27fyCoewEhcd2WzSE5N4fROOsA5cvWYcZHVenGb3Zcaiszf5YECDZUkWnP3Fuf-DWvCPd2RyLXBgjsFSkD8aX46QKQygdGuvNSHufze-ZWaVISUhbb_a9QsSw2aBiM9UGkez069UOYEHMb2QReQ35JSAClh7perjLKnCjs-czXTTApmciFIpmwVO83yXNckwQPGnze-4k1jNy__f3SYpy4Nuk5EGXKLl_Aj19AfU0Ms3dmFhcl32xsB3Gq8EjBOMWDJ5ipbPjvsVr851qerpIIrSt-9pHMcRtW-MhX2xcEd7GCb5zsclgobwFguWqxZ0kpl7x-pmQL74pNgmfgqv3PLMxbT2SI6LaHiFDd4dlLpCiLLUKmuPonI5xckHp_EqFAwxts0p2Y209PRAeTVLhabrSn9N41VEY8UbjH0NikR2EyyqopGys16tH7Odq6Yq1Pc-cbe4139WACZvJGDtjVVwkace_T85OzUqIs59L7kgjPolw-RCwNCMGzrQDX6GS9vCPrvV3RgqT27GlClFzgNDmSDNH1ITUTghKtX4ySJlpFXWEz5ZW7gIV5NfrP9VHAr81ksXal9jiJ4TJo9rW6f7SK6wSi11n2x3qONlneASIxrn0cbLhMvCxDw5YJRLJkEn9DMc7lq4aqZCjE-BvX22YNCFPUvv2HoS8VGxvOPdp-RWEfkWTdTyr1ZsCI7ImOTtsSRT5DF71_VSEnbuE-0YclUo31FN2AASXriTFW3WYtD-ccHpfJ-R3rYouklkhNjZYWzJ0CK9zaWJ6wCH5riANaXuc6kuxv_WO8YtcbVtlQ3ZfY-PZ7aXLrEv43r_uP3nUx_nyV9rFH-Y0BST42zZ6zqxMB44M60VjPGzObjWa0jSPYGI3fUyWgHOrkXI8lA3SgIChwDETOLJMU9GDv7Qd-Odu-51xPXAB18f8puBsDuoUmvq-U127neCQ-qXhN_R9ZMGPNpeDeWZ7Y8OJz4aYDSF23vg3b9I8zO42jJ0TAqyfQQGEkDWGHhd9AP-4P6gkzvcI4kRW1h2_s2V8llkPmiyN09tIt9FxkpI_ioEWf12pyHOC6EiOs8OrfRIwREdLo8KRNOpgHOBivMTwIsOwBDfcCMJylKhcJHMZlugl3Unmm8G56mKE_wAB-niEbNCrFKcdDVnegj-pVJM_sKk1v7pT9ZYcWxR8zmegPYjSKJWhWEqCsqKdwacdAVA_D7eIs0xXVyzvhuKDjpNTdpy6gCfqY8II7f_fYwMs4Sftsk_wXy8JFpwZqnb88fo6JJe_gdKFWMJec9JaGk3DGA5NWAUI3iqNLoSuCbg5tSizfFtSfoB7dkGDfrQgyX_4F2wpH9jqf1hFBLZqu5583zDTd2nmjxChlW1h6U6Ms-gyG2-w245gfn5BietBqS3Wl1aSWewdRyLS5wmfwzlQQ";
    const GOLDEN_HS512_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.SjFpMswd52lQbmr9_--UDbbP7nsLuCBqaiW6waRDSLHKw5dtFQbekvYBcmcwo36_zJNi1geyRxMipjIi9Uwqkg";
    const GOLDEN_MLDSA65_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.W-WXo_1MtquPiqlqlZf6zQgE8F1YGWvUnZriI6H7j4arMJ_8vpU4BXsQVy5qaA28WJiElGJVBy-cpVsNBcwoMsS1g4T2ZekXdVcuRmlRxRIFP39QpLqiR6ZD4Bq5Ud4obQM7A5knsqAO-psfSq3r5jLuIBncSQ9PO9X6zEw4BaF89WV8PBO2AArpMGIBX99RZKKhHC3MSdnl4iqB8RAd3R8lY1pIA_-qKxET3Z8Hk-K4g39aRkxpyInBBlGCXG3E0iuT0q9Jkt3y1T2c7xTCX0pzGUXlkfOjYk8QB4AWky0ULCGSDhhUY5eEidqYQ6UhCxc8MnjacU0Bq6XsPh8DHgv3lTdG4b2a9_SkyIptDihvf2GLz_PKwFccn3cG4iQpk9LDFFBmXk5Q-JUdjr_oCJ0ct7KiumA8KTCERJEIsg0B5S5ITFqxFNrHxnRhIE9GmeBWtid3jznbVDmxhMjt2gxiEeat7ct_5UqIjZwnVI8Zh4WmcnfY15I3frb7KBy2lUbKyZoV0JGZJfEd0OvhtUjVZGL3BywiYItF65Pf_bIQvnLm8-Crclmwby8y3-rBdr-bdaS6SN_oYlupnYJFzNKUSdEmUiK3wG0Nt5f5xw9an5pYBKATR23V4UdI7Z47uWHWtiQJgjrBtAQct53TFkvprQ4YSo3nY3tisF7iugq3vbMGkgBdmJ1W6jeXKoW0QbQzp_ctvqfNn3-UBhD6W5o6_6OiYc3btt7xpc07Z24rwfR3ZtDAThi6kFOcD2SMt7N6rn5hkFBnMKHaW2vYUMZSp2Ydc2vUn1POtAJqht5bsD9Xpp0KSwU7alE_bCOc1G7DViVSEu3rfie1ujtOxQgPXCYeI4YIxQaWKLPJrZFpV66I3YapUstZ7ayEjB-36esmcuP2pYcRYgCMnk0ZiZzsG2P3ycBMZoq7e3PXo8aIi3m57vLdmUAmEODB0BwHLvCvck3XAfZ6h9jMmMvlboUnrlxovIARYP13_1SDK-trTfAULsCMCYzSp2nCf-e5_qMvW6f9SActmwctXOC31qlpiCyRLxrrp4w3_vZX1u8ui7S2pEsL1-8tnINtM1caWgfElbZX_Tf-uaBzsS7P8-gxZxE7xgm0GPcMBqF-NGcTKZc9V8_ivKfo9RaBTD0WoLf5JRW0g009D-BO9xYgWrLCDJjXVHLHyGRE9J555NcN6x79g_TPZd0yMVonj1LNtlvjtCXTSIxOUUERWKHBUNXyz4TXbnTtBnZp_zdXi8sSA5rkp5KCy7Hlgc3nTF5oMtVEQcRQcq3baKLgpEOUvPEjwvu94BTZEKqc7tKR-Z_QWTmk0EPhXb0cNhtS5hF4F5MVyG9GyVz2sr8gMzdUqfoG--XGMRoU65komTRs59F85EqPHc3BhleP9CCsswezSOHZ-MMs4XdTmKNIc7pGDe09UbN92lMSlDwkn-sV8Fa8MA2L-OaLlZBZMQxOtO_pxXQQ6_sawpIZ98EQNBPDqo1EP0-RtcvvxOrydj0KHmFLdBu6i3KQXvCN1K_mV5TQsDbzNi_2B_eFU_GOONZ1hZQphpA9RCVSZZxEJvJ4VfWw1l_7N2eAq_AMHTGRLEd9D-HtR--tJeTVaiRFRTJQ-t-RVFMbkEwXZSV5I-hejaBPFuiaqqNhnDneo-JSuSkPYoYLLAmAgr8A2itc3SMztAi2DV3AkloNgTC8o4_J_U-7MB7HRtjyWxSiW8RKgb2k7oaam0YK11Euh-ywz0nPE82aDqAgdwUOpjoBHk7LPFrn4C4qExRnJvvRn89bdhWE_958AaYSL9s9eReDpMX6GDkygSW0YyiKpSPAdi36Vnc-arTCTXlb-s2op3eSgNiotSeQxmE5CYle8Hc8uRJ1UkIbpgmjPnHh-8XMVHN1gMRhZbKcJHeDI5g3V4XLAWDb_nLng8tEHIccT-6d5tgletjUVb2XKgqWIvB-Di6YRo8Sp6ozITTPjfrflCOisx8z8JdaJJ9fxgZX-CSBvAK0EEU62fX4a9pwcypJfRxOMLc2QfN6MwO7MDnL1JAV4y_7hsgN4m4zbDvycX2LGNiO6r5Qj1xwqoosUsAfiSXHlW4nbaRwrYeewicNoO5i8LPAtesLf6IVYF0uvS3R1jI6KapnZvUOdJnU37b2-gzyMu8uxRREdsMtPltLzZR-CLJL2KO0JyCxHlP_3l8ifnpqaEfbUbvCTHfTpjkCxLg2OMmMggq5VODJJlCD_9g0Uv7QFTYKKWQ8ZvWIuCv_t9AdvrUp6-UUO6R-270pViZnqQgFVS7ELi8YoEPG9q3CympwZ-nhWZ3_c4Q7cQcirP5wMSp1YvBmhOgZTppQ1K73lXLKMwvCoKP1V0gMa3x62oKmG0-MhS9kSUtIT3CeAK07OSOGB3Pz-cGZD_w-3dleOAgRPPmoq60Rr2c58YoOW-hZL4Nj6eWgJwIU9l1bUUt8Q1-1Yw-92b7_Ua8qPCPzPUtkoLX6QsD5aOi9euzvHYZOGYA7BwxxNGO-hhADD0EcaApeqsp8tgaoVk2eCRIO0KeeU7l4WsH1ASgNRveweAlqyCTCnN05y-0CLXCOQ_ZAqtnWajO_1sYZ-MFibWk2vUeNoXNr08NWYsIL9-WraX_MOu5rCcZVx_ebZTGJGB-IYkuPVBKB2g4Q1XqRkZD-3BPxYE-C8Gt43GUbpACqAAvp6yxkpoQRNuHr49wxnSWd4AYM0DGuOR8LekXsr6W3NZ8MuMcY4RGHASOlZDbD13IV29paZTd5Ovs4gEuM4yhwuC-Amxz-jx9LHUvyffAWzsmwlWl6-lK2ogCyfO7zxqFa2Xdsvw85pJOAmT-maUwp8RSeXMGXP9LBjMY-x9uYHKG5zfEWaILT-4a2j2DjqSV5vOsOJdymwpp355_CwnN5L7DUxXbZ0i0UmadLuGZrF78WJ0Ig1IeHuV3s9exStiZoEcwh2At_pRTCHQTd3_wxrsLzbCJkg0ZvNWPKmWRS4pkHdl8DNJFqV-crKYFbhfn3nTjsnd63GRvNl54zjPl0PhRgW-VlyQGlZSL3aTsUDrkhxnfmOkNXijlfNWNrEDoITdMff67QCZJB2_0O6wuyCFtjmmx8qTnBLouSCywi-1XV9wYItwRp4VCGXV0ucI2S9xf2lgg-j2N_PH6PHXN30JFJJ1mOkoTgMaFQ7s8UHP6E6J0g1WJkc1faw2S8VtMe6SdHQvDmvFS9dMEU7WNCAtU1pb2rO4WloZUfpg_7BRhwZ8nBltjr6gPY2QtJvr90U40w8Cblt8T2Uprxarl4ZrkOAnFMxm1ljaXntz5yCy4S6DcWxDK-jIioB6vZutmqj1Ks34L8bVftLH3RpTX7lEpMwrZDrPe5-KZG5gbpnElcKqDd451I_cBhI5Bwi1P6PpQ80LtWwRteQKQNy2IaH2-NzCy__O4ruxNfOBq941lGVWcTjqGzClvqoJE3Tvkw-_2e4a8JdBtkYFwciqWkuko2ygCjINsqcGdAWpGbkS9BsctuFN8z0AgOJi3E4DAiX5ldWNoCHZYok0pRnyuJs3bsA-OQwSQNJzgm46AdRjFy6VQYEft7nkGlvHZCSu57JXyXkYJ_CvRs6uN_7t9p-7z8zQdw4PWFXK6boKksQ-mAZSv_--b3HLFYVBx2oSpR4VBR07yJ8xI2Vqw18t41BVF69E_-ftyoxuXSDgHY3rc6jOpZs0od65s4VX8KatBiZ_GwNagvIW7311RltrYcBY-fCLi52zh_fHVTfm-PxkAS2aFe3f8INqAUsF-sdRCvNzib_-F2odw9JPAm9q93kgp-ETWkdLYELJaEcyD8J_h1tgUd25njqhASix_NjojAbzVAJihsxnNG0en-TBg5Awr_f95te9qItVdOLQ_280xB1zsQjO_CqE34Br6fwVU9aFX408lIX9xW3UGMfDlA6yaao6xx_Qxme0xhmXlYsL3ilpJ0C1htq88Vsvba3je-KGxKZe9q2QvHRw0FzdMjUTsio7xoGeG93uAAwrZy7LmiVL-eEeqa-81PDbjx1q54_ZXcn1oewIa46QipiRg32YLhn-6qLaKLphh48Rn-F-_JKoN6KhovUQl-T6Lwc24275T2e_FEOWadWP__6w0LVO3xT1qHnMewuJjRlicksvtB8_hhymKJfim245bbrtJd51mzXPUu-GV_oPU2ebFPX9AYg0ss6z1gcMObeFF2Etf6FVZys8iohiaDk4q1ufLInb7ZNTNeZtFxAUn68UXIxgrjPxHfFsAcLTBiVOo4HmRKlxSDOxsqqpwVSAivGhwZ3k0CUKQmmUm19r3vyQU0ETh5_RJ6pMD6MUz1WMn2ocoXGyqCn8vWFRhrqc8XHzRCSFGUl5y2EhcaHR5JbaUR1wwUKmfJz9QAAAAAAAAAAAAAAAAAAAAABwwWHiAn";

    fn golden_verifier(aud: Option<&str>) -> TokenVerifier {
        let hs512 = hex::decode(GOLDEN_HS512_KEY_HEX).unwrap();
        let sk =
            parse_mldsa65_secret_bytes(&hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap()).unwrap();
        let pk = parse_mldsa65_pubkey_bytes(GOLDEN_MLDSA65_PK_B64.as_bytes()).unwrap();
        assert_eq!(sk.get_public_key().into_bytes(), pk.clone().into_bytes());
        TokenVerifier::from_materials(
            Some(hs512),
            Some(sk),
            Some(pk),
            None,
            Some("https://auth.servworks.dev/".into()),
            aud.map(str::to_owned),
        )
        .unwrap()
    }

    #[test]
    fn golden_vectors_verify_and_ignore_sibling_services() {
        let v = golden_verifier(Some("bank"));
        let now = 1_763_308_800;

        let hs_claims = v.verify_at(GOLDEN_HS512_TOKEN, now).unwrap();
        assert_eq!(hs_claims.sub, "alice");
        assert_eq!(hs_claims.jti, "0195f3a4-0000-7000-8000-000000000001");
        assert!(!hs_claims.admin);

        let pq_claims = v.verify_at(GOLDEN_MLDSA65_TOKEN, now).unwrap();
        assert_eq!(pq_claims.sub, "alice");
        assert_eq!(pq_claims.jti, "0195f3a4-0000-7000-8000-000000000001");
    }

    #[test]
    fn golden_negative_cases_rejected() {
        let v = golden_verifier(Some("bank"));
        let now = 1_763_308_800;

        let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#);
        let parts: Vec<&str> = GOLDEN_HS512_TOKEN.split('.').collect();
        let none_tok = format!("{none_hdr}.{}.{}", parts[1], parts[2]);
        assert!(v.verify_at(&none_tok, now).is_err());

        let mut tampered_payload = parts[1].as_bytes().to_vec();
        tampered_payload[4] = if tampered_payload[4] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered_tok = format!(
            "{}.{}.{}",
            parts[0],
            std::str::from_utf8(&tampered_payload).unwrap(),
            parts[2]
        );
        assert!(v.verify_at(&tampered_tok, now).is_err());

        assert!(v.verify_at(GOLDEN_HS512_TOKEN, 4_102_444_800).is_err());
        assert!(v.verify_at(GOLDEN_HS512_TOKEN, 1_763_308_799).is_err());

        let wrong_aud = golden_verifier(Some("silo"));
        assert!(wrong_aud.verify_at(GOLDEN_HS512_TOKEN, now).is_err());

        let wrong_iss = TokenVerifier::from_materials(
            Some(hex::decode(GOLDEN_HS512_KEY_HEX).unwrap()),
            None,
            None,
            None,
            Some("https://evil.example/".into()),
            Some("bank".into()),
        )
        .unwrap();
        assert!(wrong_iss.verify_at(GOLDEN_HS512_TOKEN, now).is_err());
    }

    #[test]
    fn issue_and_verify_roundtrip_and_glob_or_merge() {
        let v = golden_verifier(Some("silo"));
        let mut access = SiloAccess::default();
        access.buckets.insert(
            "prod-*".into(),
            BucketPermissions {
                read: true,
                write: false,
                delete: false,
                admin: false,
            },
        );
        access.buckets.insert(
            "prod-logs".into(),
            BucketPermissions {
                read: false,
                write: true,
                delete: false,
                admin: false,
            },
        );
        access.prefixes.insert(
            "shared/alice/*".into(),
            PrefixPermissions {
                read: true,
                write: true,
                delete: false,
            },
        );

        for alg in [TokenAlg::Hs512, TokenAlg::MlDsa65] {
            let (tok, issued, used_alg) = v
                .issue_at(
                    "alice".into(),
                    1_800_000_000,
                    Duration::from_secs(3600),
                    false,
                    access.clone(),
                    Some(alg),
                )
                .unwrap();
            assert_eq!(used_alg, alg);
            let verified = v.verify_at(&tok, 1_800_000_010).unwrap();
            assert_eq!(verified.jti, issued.jti);
            assert!(
                verified
                    .access
                    .allows(false, "prod-logs", Some("a"), S3Permission::Read)
            );
            assert!(
                verified
                    .access
                    .allows(false, "prod-logs", Some("a"), S3Permission::Write)
            );
            assert!(
                !verified
                    .access
                    .allows(false, "prod-logs", Some("a"), S3Permission::Delete)
            );
            assert!(verified.access.allows(
                false,
                "shared",
                Some("alice/doc.txt"),
                S3Permission::Write
            ));
            assert!(!verified.access.allows(
                false,
                "shared",
                Some("bob/doc.txt"),
                S3Permission::Read
            ));
        }
    }
}
