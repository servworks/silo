pub mod endpoints;
pub mod flows;
pub mod proxy;

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, header, request::Parts},
};

use crate::server::{
    AppState,
    api::ApiError,
    db::tokens::{self, JtiStatus},
    token::{Claims, S3Permission, SiloAccess},
};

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
    pub auth_method: AuthMethod,
    pub claims: Option<Claims>,
    pub access: SiloAccess,
}

impl Identity {
    pub fn anonymous() -> Self {
        Self {
            sub: String::new(),
            admin: false,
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
        self.signed_in() && self.access.allows(self.admin, bucket, key, perm)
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
        auth_method: AuthMethod::Jwt,
        access: claims.access.clone(),
        claims: Some(claims),
    })
}

pub fn parse_bearer_header(headers: &HeaderMap) -> Option<Result<&str, ()>> {
    let raw = headers.get(header::AUTHORIZATION)?;
    let Ok(text) = raw.to_str() else {
        return Some(Err(()));
    };
    let mut parts = text.split_whitespace();
    let Some(scheme) = parts.next() else {
        return Some(Err(()));
    };
    let Some(token) = parts.next() else {
        return Some(Err(()));
    };
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Some(Err(()));
    }
    Some(Ok(token))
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

        if let Some(proxy_cfg) = &state.config.auth.proxy {
            let peer_ip = parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip());
            if let Some(pid) = proxy::extract_proxy_identity(
                proxy_cfg,
                &state.trusted_proxy_nets,
                state.proxy_secret.as_deref().map(Vec::as_slice),
                peer_ip,
                false,
                &parts.headers,
            ) {
                return Ok(Identity {
                    sub: pid.sub,
                    admin: pid.admin,
                    auth_method: AuthMethod::Proxy,
                    claims: None,
                    access: SiloAccess::default(),
                });
            }
        }

        Ok(Identity::anonymous())
    }
}
