use std::{path::Path, time::Duration};

use anyhow::{Context, Result, anyhow, ensure};
use fips204::{
    ml_dsa_65::{PrivateKey, PublicKey},
    traits::{SerDes, Signer},
};
use glob::Pattern;
use uuid::Uuid;
use zeroize::Zeroizing;

pub use oath::claims::{
    Audience, SERVWORKS_CLAIMS_KEY as SERVWORKS_CLAIM_NAMESPACE, ServworksClaims, SiloAccess,
    SiloBucketPermissions as BucketPermissions, SiloPermission,
    SiloPrefixPermissions as PrefixPermissions, glob_matches, glob_matches_literal_slash,
};
pub use oath::token::{
    TokenAlg, generate_hs512_key_b64,
    generate_mldsa65_keypair_b64 as generate_mldsa65_seed_and_pk_b64, load_mldsa65_pubkey_file,
    load_mldsa65_secret_file, parse_mldsa65_pubkey_bytes, parse_mldsa65_secret_bytes, unix_now,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3Permission {
    Read,
    Write,
    Delete,
    BucketAdmin,
    CreateBucket,
}

impl From<S3Permission> for SiloPermission {
    fn from(perm: S3Permission) -> Self {
        match perm {
            S3Permission::Read => Self::Read,
            S3Permission::Write => Self::Write,
            S3Permission::Delete => Self::Delete,
            S3Permission::BucketAdmin => Self::Admin,
            S3Permission::CreateBucket => Self::CreateBucket,
        }
    }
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

impl From<oath::token::Claims> for Claims {
    fn from(c: oath::token::Claims) -> Self {
        Self {
            sub: c.sub,
            exp: c.exp,
            iat: c.iat,
            nbf: c.nbf,
            iss: c.iss,
            aud: c.aud,
            jti: c.jti,
            admin: c.servworks.admin,
            access: c.servworks.silo.unwrap_or_default(),
        }
    }
}

pub trait BucketPermissionsExt {
    fn any(&self) -> bool;
    fn effective_read(&self) -> bool;
    fn effective_write(&self) -> bool;
    fn effective_delete(&self) -> bool;
    fn is_subset_of(&self, cap: &Self) -> bool;
}

impl BucketPermissionsExt for BucketPermissions {
    fn any(&self) -> bool {
        self.read || self.write || self.delete || self.admin
    }

    fn effective_read(&self) -> bool {
        self.read || self.admin
    }

    fn effective_write(&self) -> bool {
        self.write || self.admin
    }

    fn effective_delete(&self) -> bool {
        self.delete || self.admin
    }

    fn is_subset_of(&self, cap: &Self) -> bool {
        (!self.read || cap.effective_read())
            && (!self.write || cap.effective_write())
            && (!self.delete || cap.effective_delete())
            && (!self.admin || cap.admin)
    }
}

pub trait PrefixPermissionsExt {
    fn any(&self) -> bool;
}

impl PrefixPermissionsExt for PrefixPermissions {
    fn any(&self) -> bool {
        self.read || self.write || self.delete
    }
}

fn match_glob(pattern: &str, value: &str, literal_slash: bool) -> bool {
    if literal_slash {
        glob_matches_literal_slash(pattern, value)
    } else {
        glob_matches(pattern, value)
    }
}

const MAX_ACCESS_PATTERNS: usize = 128;
const MAX_PATTERN_LEN: usize = 256;
const MAX_WILDCARDS_PER_PATTERN: usize = 4;

fn validate_glob_pattern(pattern: &str) -> Result<()> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= MAX_PATTERN_LEN,
        "access pattern length must be 1..={MAX_PATTERN_LEN}"
    );
    ensure!(
        !pattern.bytes().any(|b| b.is_ascii_control()),
        "access pattern must not contain control characters"
    );
    let star_count = pattern.bytes().filter(|&b| b == b'*').count();
    ensure!(
        star_count <= MAX_WILDCARDS_PER_PATTERN,
        "access pattern may contain at most {MAX_WILDCARDS_PER_PATTERN} '*' wildcards"
    );
    Pattern::new(pattern).with_context(|| format!("invalid glob pattern {pattern:?}"))?;
    Ok(())
}

fn is_valid_subject(sub: &str) -> bool {
    !sub.is_empty()
        && sub.len() <= 256
        && sub == sub.trim()
        && !sub.bytes().any(|b| b.is_ascii_control())
}

pub trait SiloAccessExt {
    fn validate(&self) -> Result<()>;
    fn bucket_permissions(&self, bucket: &str) -> BucketPermissions;
    fn prefix_permissions(&self, bucket: &str, key: &str) -> PrefixPermissions;
    fn allows_s3(&self, admin: bool, bucket: &str, key: Option<&str>, perm: S3Permission) -> bool;
    fn has_any_bucket_access(&self, admin: bool, bucket: &str) -> bool;
    fn has_prefix_grant_in_bucket(
        &self,
        bucket: &str,
        pred: impl Fn(&PrefixPermissions) -> bool,
    ) -> bool;
    fn can_read_under_prefix(&self, admin: bool, bucket: &str, common_prefix: &str) -> bool;
    fn subsumes(&self, caller_admin: bool, requested: &SiloAccess) -> bool;
}

impl SiloAccessExt for SiloAccess {
    fn validate(&self) -> Result<()> {
        let total = self.buckets.len().saturating_add(self.prefixes.len());
        ensure!(
            total <= MAX_ACCESS_PATTERNS,
            "access policy exceeds maximum of {MAX_ACCESS_PATTERNS} patterns"
        );
        for pattern in self.buckets.keys() {
            validate_glob_pattern(pattern)?;
            ensure!(
                !pattern.contains('/'),
                "bucket pattern {pattern:?} must not contain '/'"
            );
        }
        for pattern in self.prefixes.keys() {
            validate_glob_pattern(pattern)?;
            let (bucket_pat, key_pat) = pattern
                .split_once('/')
                .ok_or_else(|| anyhow!("prefix pattern {pattern:?} must contain '/'"))?;
            ensure!(
                !bucket_pat.is_empty() && !key_pat.is_empty(),
                "prefix pattern {pattern:?} must have non-empty bucket and key segments"
            );
            Pattern::new(bucket_pat)
                .with_context(|| format!("invalid bucket glob in prefix {pattern:?}"))?;
            Pattern::new(key_pat)
                .with_context(|| format!("invalid key glob in prefix {pattern:?}"))?;
        }
        Ok(())
    }

    fn bucket_permissions(&self, bucket: &str) -> BucketPermissions {
        let mut merged = BucketPermissions::default();
        for (pattern, perms) in &self.buckets {
            if glob_matches_literal_slash(pattern, bucket) {
                merged.merge_or(perms);
            }
        }
        merged
    }

    fn prefix_permissions(&self, bucket: &str, key: &str) -> PrefixPermissions {
        let mut merged = PrefixPermissions::default();
        for (pattern, perms) in &self.prefixes {
            if let Some((bucket_pat, key_pat)) = pattern.split_once('/')
                && glob_matches_literal_slash(bucket_pat, bucket)
                && glob_matches(key_pat, key)
            {
                merged.merge_or(perms);
            }
        }
        merged
    }

    fn allows_s3(&self, admin: bool, bucket: &str, key: Option<&str>, perm: S3Permission) -> bool {
        let oath_perm = SiloPermission::from(perm);
        if self.allows(admin, bucket, None, oath_perm) {
            return true;
        }
        match key {
            Some(k) => {
                self.allows(admin, bucket, Some(k), oath_perm)
                    && match perm {
                        S3Permission::Read => self.prefix_permissions(bucket, k).read,
                        S3Permission::Write => self.prefix_permissions(bucket, k).write,
                        S3Permission::Delete => self.prefix_permissions(bucket, k).delete,
                        S3Permission::BucketAdmin | S3Permission::CreateBucket => false,
                    }
            }
            None => {
                perm == S3Permission::Read && self.has_prefix_grant_in_bucket(bucket, |p| p.read)
            }
        }
    }

    fn has_any_bucket_access(&self, admin: bool, bucket: &str) -> bool {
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
                && glob_matches_literal_slash(bucket_pat, bucket)
            {
                return true;
            }
        }
        false
    }

    fn can_read_under_prefix(&self, admin: bool, bucket: &str, common_prefix: &str) -> bool {
        if self.allows_s3(admin, bucket, Some(common_prefix), S3Permission::Read) {
            return true;
        }
        for (pattern, perms) in &self.prefixes {
            if !perms.read {
                continue;
            }
            if let Some((bucket_pat, key_pat)) = pattern.split_once('/')
                && glob_matches_literal_slash(bucket_pat, bucket)
                && glob_can_match_prefix(key_pat, common_prefix)
            {
                return true;
            }
        }
        false
    }

    fn subsumes(&self, caller_admin: bool, requested: &SiloAccess) -> bool {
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
            let cap = bucket_permissions_for_pattern(self, req_pat);
            if !req_perms.is_subset_of(&cap) {
                return false;
            }
        }
        for (req_pat, req_perms) in &requested.prefixes {
            if !req_perms.any() {
                continue;
            }
            let Some((req_bucket_pat, req_key_pat)) = req_pat.split_once('/') else {
                return false;
            };
            let mut cap = PrefixPermissions::default();
            let bp = bucket_permissions_for_pattern(self, req_bucket_pat);
            cap.read |= bp.effective_read();
            cap.write |= bp.effective_write();
            cap.delete |= bp.effective_delete();
            for (pat, perms) in &self.prefixes {
                if let Some((holder_bucket_pat, holder_key_pat)) = pat.split_once('/')
                    && pattern_covers(holder_bucket_pat, req_bucket_pat, true)
                    && pattern_covers(holder_key_pat, req_key_pat, false)
                {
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
}

fn bucket_permissions_for_pattern(access: &SiloAccess, requested_pat: &str) -> BucketPermissions {
    let mut merged = BucketPermissions::default();
    for (pat, perms) in &access.buckets {
        if pattern_covers(pat, requested_pat, true) {
            merged.merge_or(perms);
        }
    }
    merged
}

fn pattern_covers(holder: &str, requested: &str, literal_slash: bool) -> bool {
    if literal_slash && requested.contains('/') {
        return false;
    }
    if holder == "*" || holder == requested {
        return true;
    }
    if let Some(prefix) = holder.strip_suffix('*')
        && !prefix.contains(['*', '?', '['])
        && requested.starts_with(prefix)
    {
        return !literal_slash || !requested[prefix.len()..].contains('/');
    }
    !requested.contains(['*', '?', '[']) && match_glob(holder, requested, literal_slash)
}

enum GlobAtom {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl GlobAtom {
    fn matches_char(&self, ch: char) -> bool {
        match self {
            Self::Star | Self::AnyChar => true,
            Self::Literal(c) => *c == ch,
            Self::Class { negated, ranges } => {
                let hit = ranges.iter().any(|(lo, hi)| *lo <= ch && ch <= *hi);
                if *negated { !hit } else { hit }
            }
        }
    }
}

fn parse_glob_atoms(pattern: &str) -> Option<Vec<GlobAtom>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut atoms = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                    atoms.push(GlobAtom::Star);
                }
                i += 1;
            }
            '?' => {
                atoms.push(GlobAtom::AnyChar);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                if j >= chars.len() {
                    return None;
                }
                let negated = if chars[j] == '!' {
                    j += 1;
                    true
                } else {
                    false
                };
                let mut ranges = Vec::new();
                let start = j;
                while j < chars.len() && (chars[j] != ']' || j == start) {
                    if j + 2 < chars.len() && chars[j + 1] == '-' && chars[j + 2] != ']' {
                        ranges.push((chars[j], chars[j + 2]));
                        j += 3;
                    } else {
                        ranges.push((chars[j], chars[j]));
                        j += 1;
                    }
                }
                if j >= chars.len() || chars[j] != ']' {
                    return None;
                }
                atoms.push(GlobAtom::Class { negated, ranges });
                i = j + 1;
            }
            c => {
                atoms.push(GlobAtom::Literal(c));
                i += 1;
            }
        }
    }
    Some(atoms)
}

fn glob_can_match_prefix(pattern: &str, prefix: &str) -> bool {
    if Pattern::new(pattern).is_err() {
        return false;
    }
    let Some(atoms) = parse_glob_atoms(pattern) else {
        return false;
    };
    let n = atoms.len();
    let mut states = vec![false; n + 1];
    states[0] = true;

    let close_stars = |st: &mut [bool]| {
        for idx in 0..n {
            if st[idx] && matches!(atoms[idx], GlobAtom::Star) {
                st[idx + 1] = true;
            }
        }
    };
    close_stars(&mut states);

    for ch in prefix.chars() {
        let mut next = vec![false; n + 1];
        for idx in 0..n {
            if !states[idx] {
                continue;
            }
            match &atoms[idx] {
                GlobAtom::Star => {
                    next[idx] = true;
                }
                atom if atom.matches_char(ch) => {
                    next[idx + 1] = true;
                }
                _ => {}
            }
        }
        close_stars(&mut next);
        states = next;
        if !states.iter().any(|&s| s) {
            return false;
        }
    }
    states.iter().any(|&s| s)
}

#[derive(Debug, Clone)]
pub struct TokenVerifier {
    inner: oath::token::TokenVerifier,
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
        if let (Some(pk), Some(sk)) = (&mldsa65_pk, &mldsa65_sk) {
            ensure!(
                pk.clone().into_bytes() == sk.get_public_key().into_bytes(),
                "ML-DSA-65 public key does not match private key"
            );
        }
        let default_alg = hs512.as_ref().map(|_| TokenAlg::Hs512);
        let inner = oath::token::TokenVerifier::from_materials(
            hs512, mldsa65_sk, mldsa65_pk, hs256, issuer, audience,
        )?
        .with_default_alg(default_alg);
        Ok(Self { inner })
    }

    pub fn inner(&self) -> &oath::token::TokenVerifier {
        &self.inner
    }

    pub async fn refresh_jwks(&self, client: &reqwest::Client, jwks_url: &str) -> Result<usize> {
        self.inner.refresh_jwks(client, jwks_url).await
    }

    pub fn spawn_jwks_refresher(
        &self,
        jwks_url: String,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        self.inner.spawn_jwks_refresher(jwks_url, interval)
    }

    pub fn has_any_verifier(&self) -> bool {
        self.inner.has_any_verifier()
    }

    pub fn default_signing_alg(&self) -> Result<TokenAlg> {
        self.inner.default_signing_alg()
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
        ensure!(
            is_valid_subject(&sub),
            "subject must be 1..=256 trimmed characters without control chars"
        );
        ensure!(
            !ttl.is_zero() && ttl.as_secs() > 0,
            "token TTL must be at least 1 second"
        );
        let alg = match alg {
            Some(a) => a,
            None => self.default_signing_alg()?,
        };
        let exp = now
            .checked_add(ttl.as_secs())
            .ok_or_else(|| anyhow!("token expiry overflow"))?;
        let jti = Uuid::now_v7().to_string();
        let aud = self
            .inner
            .audience
            .as_ref()
            .map(|a| Audience::Many(vec![a.clone()]));
        let oath_claims = oath::token::Claims {
            sub,
            iss: self.inner.issuer.clone(),
            aud,
            iat: now,
            nbf: now,
            exp,
            jti,
            servworks: ServworksClaims {
                admin,
                silo: Some(access),
                ..Default::default()
            },
        };
        let encoded = self.inner.sign_claims(&oath_claims, alg)?;
        Ok((encoded, Claims::from(oath_claims), alg))
    }

    pub fn verify(&self, token: &str) -> Result<Claims> {
        self.verify_at(token, unix_now())
    }

    pub fn verify_at(&self, token: &str, now: u64) -> Result<Claims> {
        let oath_claims = self.inner.verify_at(token, now)?;
        ensure!(
            is_valid_subject(&oath_claims.sub),
            "missing or invalid sub claim"
        );
        Ok(Claims::from(oath_claims))
    }
}

pub fn load_hmac_key_file(path: &Path, min_bytes: usize) -> Result<Vec<u8>> {
    let raw = Zeroizing::new(
        std::fs::read(path).with_context(|| format!("reading key file {}", path.display()))?,
    );
    parse_hmac_key_bytes(&raw, min_bytes)
        .with_context(|| format!("parsing key file {}", path.display()))
}

pub fn parse_hmac_key_bytes(raw: &[u8], min_bytes: usize) -> Result<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        ensure!(!trimmed.is_empty(), "HMAC key must not be empty");
        return oath::token::parse_hmac_key_bytes(trimmed.as_bytes(), min_bytes);
    }
    oath::token::parse_hmac_key_bytes(raw, min_bytes)
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use fips204::{ml_dsa_65, traits::KeyGen};
    use oath::golden::{
        GOLDEN_HS512_KEY_HEX, GOLDEN_HS512_TOKEN, GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_SEED_HEX,
        GOLDEN_MLDSA65_TOKEN,
    };

    use super::*;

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
                    .allows_s3(false, "prod-logs", Some("a"), S3Permission::Read)
            );
            assert!(
                verified
                    .access
                    .allows_s3(false, "prod-logs", Some("a"), S3Permission::Write)
            );
            assert!(!verified.access.allows_s3(
                false,
                "prod-logs",
                Some("a"),
                S3Permission::Delete
            ));
            assert!(verified.access.allows_s3(
                false,
                "shared",
                Some("alice/doc.txt"),
                S3Permission::Write
            ));
            assert!(!verified.access.allows_s3(
                false,
                "shared",
                Some("bob/doc.txt"),
                S3Permission::Read
            ));
        }
    }

    #[test]
    fn parse_hmac_key_rejects_whitespace_bypass_and_accepts_valid_encodings() {
        assert!(parse_hmac_key_bytes(&[b' '; 128], 64).is_err());
        assert!(parse_hmac_key_bytes(format!("short{}", " ".repeat(100)).as_bytes(), 64).is_err());
        assert!(parse_hmac_key_bytes(b"\n\r\t  ", 64).is_err());

        let hex_key = parse_hmac_key_bytes(format!("{GOLDEN_HS512_KEY_HEX}\n").as_bytes(), 64)
            .expect("golden hex key with newline");
        assert_eq!(hex_key.len(), 64);

        let b64_key =
            parse_hmac_key_bytes(format!("{}\n", generate_hs512_key_b64()).as_bytes(), 64)
                .expect("base64url key with newline");
        assert_eq!(b64_key.len(), 64);

        let raw_bin: Vec<u8> = (0..64).map(|i| 0x80u8.wrapping_add(i)).collect();
        assert_eq!(parse_hmac_key_bytes(&raw_bin, 64).unwrap(), raw_bin);
    }

    #[test]
    fn strict_subject_ttl_and_mldsa65_keypair_validation() {
        let v = golden_verifier(Some("silo"));
        let now = 1_800_000_000;
        assert!(
            v.issue_at(
                "alice".into(),
                now,
                Duration::ZERO,
                false,
                SiloAccess::default(),
                None
            )
            .is_err()
        );
        for bad_sub in [
            "",
            " alice",
            "alice ",
            "ali\nce",
            "ali\0ce",
            &"a".repeat(257),
        ] {
            assert!(
                v.issue_at(
                    bad_sub.into(),
                    now,
                    Duration::from_secs(60),
                    false,
                    SiloAccess::default(),
                    None
                )
                .is_err(),
                "expected subject {bad_sub:?} to be rejected"
            );
        }

        let sk =
            parse_mldsa65_secret_bytes(&hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap()).unwrap();
        let (other_pk, _other_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x55u8; 32]);
        assert!(
            TokenVerifier::from_materials(None, Some(sk), Some(other_pk), None, None, None)
                .is_err()
        );
    }

    #[test]
    fn prefix_glob_enforces_slash_boundary_and_policy_validation() {
        let mut access = SiloAccess::default();
        access.prefixes.insert(
            "tenant*/public/*".into(),
            PrefixPermissions {
                read: true,
                write: false,
                delete: false,
            },
        );
        assert!(access.allows_s3(
            false,
            "tenant-a",
            Some("public/doc.txt"),
            S3Permission::Read
        ));
        assert!(!access.allows_s3(
            false,
            "tenant-a",
            Some("private/public/doc.txt"),
            S3Permission::Read
        ));

        let mut wildcard_prefix = SiloAccess::default();
        wildcard_prefix.prefixes.insert(
            "a*/secret".into(),
            PrefixPermissions {
                read: true,
                write: false,
                delete: false,
            },
        );
        assert!(!wildcard_prefix.allows_s3(false, "a", Some("b/secret"), S3Permission::Read));

        let mut requested_cross = SiloAccess::default();
        requested_cross.prefixes.insert(
            "other/public/*".into(),
            PrefixPermissions {
                read: true,
                write: false,
                delete: false,
            },
        );
        assert!(!access.subsumes(false, &requested_cross));

        let mut bad_no_slash = SiloAccess::default();
        bad_no_slash.prefixes.insert(
            "noslash".into(),
            PrefixPermissions {
                read: true,
                write: false,
                delete: false,
            },
        );
        assert!(bad_no_slash.validate().is_err());

        let mut bad_many_stars = SiloAccess::default();
        bad_many_stars.prefixes.insert(
            "b/*/*/*/*/*".into(),
            PrefixPermissions {
                read: true,
                write: false,
                delete: false,
            },
        );
        assert!(bad_many_stars.validate().is_err());

        let mut bad_bucket_slash = SiloAccess::default();
        bad_bucket_slash
            .buckets
            .insert("a/b".into(), BucketPermissions::default());
        assert!(bad_bucket_slash.validate().is_err());

        let mut too_many = SiloAccess::default();
        for i in 0..129 {
            too_many
                .buckets
                .insert(format!("b-{i}"), BucketPermissions::default());
        }
        assert!(too_many.validate().is_err());
    }
}
