use sqlx::{PgPool, postgres::PgPoolOptions};
use std::env;

pub async fn new_pool() -> anyhow::Result<PgPool> {
    let url = env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await?;
    Ok(pool)
}

pub mod refresh_tokens;
pub mod users;
