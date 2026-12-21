pub mod endpoints;
pub mod flows;
pub mod proxy;

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::request::Parts,
};

pub use oath::proxy::{parse_bearer_header, resolve_client_ip};

use crate::server::{
    AppState,
    api::ApiError,
    db::{
        ssh_keys::StoredScope,
        tokens::{self, JtiStatus},
    },
    token::{Claims, S3Permission, ServworksClaims, SiloAccess, SiloAccessExt},
};

pub fn resolve_requested_scope(
    caller_admin: bool,
    caller_access: &SiloAccess,
    req_admin: Option<bool>,
    req_access: Option<SiloAccess>,
    req_claims: Option<ServworksClaims>,
) -> Result<StoredScope, ApiError> {
    let any_explicit = req_admin.is_some() || req_access.is_some() || req_claims.is_some();
    if !any_explicit {
        return Ok(StoredScope {
            admin: caller_admin,
            access: caller_access.clone(),
        });
    }

    let claims_admin = req_claims.as_ref().is_some_and(|c| c.admin);
    let wants_admin = req_admin.unwrap_or(false) || claims_admin;
    if wants_admin && !caller_admin {
        return Err(ApiError::Forbidden(
            "only admins may grant admin privileges".into(),
        ));
    }

    let mut merged_access = SiloAccess::default();
    let mut has_access_spec = false;
    if let Some(claims) = req_claims
        && let Some(silo) = claims.silo
    {
        merged_access.merge_or(&silo);
        has_access_spec = true;
    }
    if let Some(acc) = req_access {
        merged_access.merge_or(&acc);
        has_access_spec = true;
    }

    if !has_access_spec && req_admin == Some(false) {
        merged_access = caller_access.clone();
    }

    merged_access
        .validate()
        .map_err(|e| ApiError::BadRequest(format!("invalid access policy: {e}")))?;

    if !caller_access.subsumes(caller_admin, &merged_access) {
        return Err(ApiError::Forbidden(
            "requested permissions exceed caller permissions".into(),
        ));
    }

    Ok(StoredScope {
        admin: wants_admin,
        access: merged_access,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Jwt,
    Proxy,
    Anonymous,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Proxy => "proxy",
            Self::Anonymous => "anonymous",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub sub: String,
    pub admin: bool,
    pub groups: Vec<String>,
    pub auth_method: AuthMethod,
    pub claims: Option<Claims>,
    pub access: SiloAccess,
}

impl Identity {
    pub fn anonymous() -> Self {
        Self {
            sub: String::new(),
            admin: false,
            groups: Vec::new(),
            auth_method: AuthMethod::Anonymous,
            claims: None,
            access: SiloAccess::default(),
        }
    }

    pub fn signed_in(&self) -> bool {
        self.auth_method != AuthMethod::Anonymous && !self.sub.is_empty()
    }

    pub fn require_signed_in(&self) -> Result<(), ApiError> {
        if self.signed_in() {
            Ok(())
        } else {
            Err(ApiError::Unauthorized)
        }
    }

    pub fn require_admin(&self) -> Result<(), ApiError> {
        self.require_signed_in()?;
        if self.admin {
            Ok(())
        } else {
            Err(ApiError::Forbidden("admin privileges required".into()))
        }
    }

    pub fn allows(&self, bucket: &str, key: Option<&str>, perm: S3Permission) -> bool {
        self.signed_in() && self.access.allows_s3(self.admin, bucket, key, perm)
    }

    pub fn jti(&self) -> Option<&str> {
        self.claims
            .as_ref()
            .map(|c| c.jti.as_str())
            .filter(|j| !j.is_empty())
    }
}

pub async fn authenticate_bearer(state: &AppState, raw_token: &str) -> Result<Identity, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or(ApiError::Unauthorized)?;
    let claims = verifier
        .verify(raw_token)
        .map_err(|_| ApiError::Unauthorized)?;

    if !claims.jti.is_empty() {
        if tokens::is_revoked_chain(&state.db, &claims.jti)
            .await
            .map_err(ApiError::Internal)?
        {
            return Err(ApiError::Unauthorized);
        }
        let status = tokens::check_jti(&state.db, &claims.jti)
            .await
            .map_err(ApiError::Internal)?;
        match status {
            JtiStatus::Revoked => return Err(ApiError::Unauthorized),
            JtiStatus::NotFound => {
                if state
                    .config
                    .auth
                    .token
                    .as_ref()
                    .is_some_and(|t| t.require_registered_jti)
                {
                    return Err(ApiError::Unauthorized);
                }
            }
            JtiStatus::Active => {}
        }
    } else if state
        .config
        .auth
        .token
        .as_ref()
        .is_some_and(|t| t.require_registered_jti)
    {
        return Err(ApiError::Unauthorized);
    }

    Ok(Identity {
        sub: claims.sub.clone(),
        admin: claims.admin,
        groups: claims.groups.clone(),
        auth_method: AuthMethod::Jwt,
        access: claims.access.clone(),
        claims: Some(claims),
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(Self(resolve_client_ip(
            peer_ip,
            &parts.headers,
            &state.trusted_proxy_nets,
        )))
    }
}

impl FromRequestParts<AppState> for Identity {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(bearer) = parse_bearer_header(&parts.headers) {
            let token = bearer.map_err(|()| ApiError::Unauthorized)?;
            return authenticate_bearer(state, token).await;
        }

        if let Some(loaded_proxy) = &state.proxy_auth {
            let peer_ip = parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip());
            let extracted =
                oath::proxy::extract_proxy_identity(loaded_proxy, &parts.headers, peer_ip, false)
                    .map_err(|_| ApiError::Unauthorized)?;
            if let Some(pid) = extracted {
                return Ok(Identity {
                    sub: pid.sub,
                    admin: pid.admin,
                    groups: pid.groups,
                    auth_method: AuthMethod::Proxy,
                    claims: None,
                    access: SiloAccess::default(),
                });
            }
        }

        Ok(Identity::anonymous())
    }
}
