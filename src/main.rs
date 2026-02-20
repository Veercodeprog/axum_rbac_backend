mod app;
mod auth;
mod db;
mod routes;

use crate::app::build_app;
use crate::auth::jwt::JwtConfig;
use crate::db::new_pool;
use axum::serve;
use dotenvy::dotenv;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenv().ok();

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let db = new_pool().await?;
    let jwt = JwtConfig::from_env()?;

    let app = build_app(db, jwt);

    let addr: SocketAddr = "127.0.0.1:8080".parse()?;
    let listener = TcpListener::bind(addr).await?;
    serve(listener, app).await?;
    Ok(())
}
