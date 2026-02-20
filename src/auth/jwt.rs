use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::env;
use uuid::Uuid;

#[derive(Clone)]
pub struct JwtConfig {
    pub secret: String,
    pub access_ttl_min: i64,
    pub refresh_ttl_days: i64,
}

impl JwtConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            secret: env::var("JWT_SECRET")?,
            access_ttl_min: env::var("ACCESS_TOKEN_TTL_MIN")?.parse()?,
            refresh_ttl_days: env::var("REFRESH_TOKEN_TTL_DAYS")?.parse()?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,  // user_id
    pub role: String, // "user" | "admin"
    pub iat: i64,
    pub exp: i64,
}

pub fn mint_access_token(cfg: &JwtConfig, user_id: Uuid, role: &str) -> anyhow::Result<String> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id.to_string(),
        role: role.to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::minutes(cfg.access_ttl_min)).timestamp(),
    };

    let header = Header::new(Algorithm::HS256);
    let token = jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_secret(cfg.secret.as_bytes()),
    )?;
    Ok(token)
}

pub fn verify_access_token(cfg: &JwtConfig, token: &str) -> anyhow::Result<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;

    let data = jsonwebtoken::decode::<Claims>(
        token,
        &DecodingKey::from_secret(cfg.secret.as_bytes()),
        &validation,
    )?;
    Ok(data.claims)
}
