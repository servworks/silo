use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use subtle::ConstantTimeEq;

use crate::server::{api::ApiError, token::SiloAccess};

pub const SSH_LOGIN_NAMESPACE: &str = "servworks-login:silo";
pub const EPHEMERAL_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING_ENTRIES: usize = 4096;

pub struct CliLoginEntry {
    pub sub: String,
    pub admin: bool,
    pub access: SiloAccess,
    pub state: String,
    expires_at: Instant,
}

pub struct SshChallengeEntry {
    pub challenge: String,
    pub username: Option<String>,
    expires_at: Instant,
}

#[derive(Default)]
pub struct AuthFlows {
    cli_codes: Mutex<HashMap<String, CliLoginEntry>>,
    ssh_challenges: Mutex<HashMap<String, SshChallengeEntry>>,
}

impl AuthFlows {
    pub fn insert_cli_code(
        &self,
        code: String,
        sub: String,
        admin: bool,
        access: SiloAccess,
        state: String,
    ) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut codes = self
            .cli_codes
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("cli login store poisoned")))?;
        codes.retain(|_, entry| entry.expires_at > now);
        if codes.len() >= MAX_PENDING_ENTRIES {
            return Err(ApiError::TooManyRequests);
        }
        codes.insert(
            code,
            CliLoginEntry {
                sub,
                admin,
                access,
                state,
                expires_at: now + EPHEMERAL_TTL,
            },
        );
        Ok(())
    }

    pub fn consume_cli_code(
        &self,
        code: &str,
        expected_state: &str,
    ) -> Result<CliLoginEntry, ApiError> {
        let now = Instant::now();
        let mut codes = self
            .cli_codes
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("cli login store poisoned")))?;
        let entry = codes.remove(code).ok_or(ApiError::Unauthorized)?;
        if entry.expires_at <= now
            || entry.state.len() != expected_state.len()
            || !bool::from(entry.state.as_bytes().ct_eq(expected_state.as_bytes()))
        {
            return Err(ApiError::Unauthorized);
        }
        Ok(entry)
    }

    pub fn insert_ssh_challenge(
        &self,
        challenge_id: String,
        challenge: String,
        username: Option<String>,
    ) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut challenges = self
            .ssh_challenges
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("ssh challenge store poisoned")))?;
        challenges.retain(|_, entry| entry.expires_at > now);
        if challenges.len() >= MAX_PENDING_ENTRIES {
            return Err(ApiError::TooManyRequests);
        }
        challenges.insert(
            challenge_id,
            SshChallengeEntry {
                challenge,
                username,
                expires_at: now + EPHEMERAL_TTL,
            },
        );
        Ok(())
    }

    pub fn consume_ssh_challenge(&self, challenge_id: &str) -> Result<SshChallengeEntry, ApiError> {
        let now = Instant::now();
        let mut challenges = self
            .ssh_challenges
            .lock()
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("ssh challenge store poisoned")))?;
        let entry = challenges
            .remove(challenge_id)
            .ok_or(ApiError::Unauthorized)?;
        if entry.expires_at <= now {
            return Err(ApiError::Unauthorized);
        }
        Ok(entry)
    }
}
