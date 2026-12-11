use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::Instant,
};

pub use oath::flows::{FLOW_TTL as EPHEMERAL_TTL, PendingSshChallenge, PendingWebCode};

use crate::server::{api::ApiError, token::SiloAccess};

pub const SSH_LOGIN_NAMESPACE: &str = "servworks-login:silo";
const MAX_PENDING_PER_IP: usize = 16;

fn rate_limit_bucket_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliScope {
    pub admin: bool,
    pub access: SiloAccess,
    pub max_exp: Option<u64>,
    pub parent_jti: Option<String>,
}

pub struct NewCliCode {
    pub sub: String,
    pub admin: bool,
    pub access: SiloAccess,
    pub state: String,
    pub max_exp: Option<u64>,
    pub parent_jti: Option<String>,
    pub client_ip: IpAddr,
}

#[derive(Default)]
pub struct AuthFlows {
    inner: oath::flows::AuthFlows<CliScope>,
    cli_ips: Mutex<HashMap<String, (IpAddr, Instant)>>,
    ssh_ips: Mutex<HashMap<String, (IpAddr, Instant)>>,
}

impl AuthFlows {
    pub fn mint_cli_code(&self, entry: NewCliCode) -> Result<String, ApiError> {
        let now = Instant::now();
        let bucket_ip = rate_limit_bucket_ip(entry.client_ip);
        let mut ips = self
            .cli_ips
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("cli login store poisoned")))?;
        ips.retain(|_, (_, created)| now.duration_since(*created) <= EPHEMERAL_TTL);
        let per_ip = ips.values().filter(|(ip, _)| *ip == bucket_ip).count();
        if per_ip >= MAX_PENDING_PER_IP {
            return Err(ApiError::TooManyRequests);
        }
        let code = self
            .inner
            .mint_web_code(
                entry.sub,
                entry.state,
                CliScope {
                    admin: entry.admin,
                    access: entry.access,
                    max_exp: entry.max_exp,
                    parent_jti: entry.parent_jti,
                },
            )
            .map_err(|_| ApiError::TooManyRequests)?;
        ips.insert(code.clone(), (bucket_ip, now));
        Ok(code)
    }

    pub fn consume_cli_code(
        &self,
        code: &str,
        expected_state: &str,
    ) -> Result<PendingWebCode<CliScope>, ApiError> {
        if let Ok(mut ips) = self.cli_ips.lock() {
            ips.remove(code);
        }
        self.inner
            .consume_web_code(code, expected_state)
            .map_err(|_| ApiError::Unauthorized)
    }

    pub fn mint_ssh_challenge(
        &self,
        username: Option<String>,
        client_ip: IpAddr,
    ) -> Result<(String, String), ApiError> {
        let now = Instant::now();
        let bucket_ip = rate_limit_bucket_ip(client_ip);
        let mut ips = self
            .ssh_ips
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("ssh challenge store poisoned")))?;
        ips.retain(|_, (_, created)| now.duration_since(*created) <= EPHEMERAL_TTL);
        let per_ip = ips.values().filter(|(ip, _)| *ip == bucket_ip).count();
        if per_ip >= MAX_PENDING_PER_IP {
            return Err(ApiError::TooManyRequests);
        }
        let namespace = oath::flows::ssh_login_namespace("silo").map_err(ApiError::Internal)?;
        let (id, challenge) = self
            .inner
            .mint_ssh_challenge(username, namespace)
            .map_err(|_| ApiError::TooManyRequests)?;
        ips.insert(id.clone(), (bucket_ip, now));
        Ok((id, challenge))
    }

    pub fn consume_ssh_challenge(
        &self,
        challenge_id: &str,
    ) -> Result<PendingSshChallenge, ApiError> {
        if let Ok(mut ips) = self.ssh_ips.lock() {
            ips.remove(challenge_id);
        }
        self.inner
            .consume_ssh_challenge(challenge_id)
            .map_err(|_| ApiError::Unauthorized)
    }
}
