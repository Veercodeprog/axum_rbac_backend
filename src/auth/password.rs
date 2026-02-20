use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use password_hash::{PasswordHasher as _, SaltString};
use rand::thread_rng;

pub fn hash_password(plain: &str) -> anyhow::Result<String> {
    // SaltString uses the RNG to generate a random salt. [page:46]
    let salt = SaltString::generate(&mut thread_rng());

    let hash = Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .to_string();

    Ok(hash)
}

pub fn verify_password(plain: &str, hash: &str) -> anyhow::Result<bool> {
    let parsed = PasswordHash::new(hash).map_err(|e| anyhow::anyhow!(e.to_string()))?;

    let res = Argon2::default().verify_password(plain.as_bytes(), &parsed);

    match res {
        Ok(()) => Ok(true),
        Err(password_hash::Error::Password) => Ok(false),
        Err(e) => Err(anyhow::anyhow!(e.to_string())),
    }
}
