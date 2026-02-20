use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use rand::{Rng, distributions::Standard};
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::db;

pub fn new_refresh_token() -> String {
    // 32 random bytes from thread_rng, then URL-safe base64 encode. [page:39]
    let bytes: [u8; 32] = rand::thread_rng().sample(Standard);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash_refresh_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn store_refresh_token(
    state: &AppState,
    user_id: uuid::Uuid,
    raw: &str,
) -> anyhow::Result<()> {
    let hash = hash_refresh_token(raw);
    let expires_at = Utc::now() + Duration::days(state.jwt.refresh_ttl_days);
    db::refresh_tokens::insert_refresh_token(&state.db, user_id, &hash, expires_at).await?;
    Ok(())
}
