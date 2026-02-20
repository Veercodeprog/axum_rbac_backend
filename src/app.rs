use axum::{Router, middleware};
use sqlx::PgPool;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use crate::auth::jwt::JwtConfig;
use crate::auth::middleware as auth_mw;
use crate::routes::{auth as auth_routes, blogs as blog_routes, cpanel as cpanel_routes};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub jwt: JwtConfig,
}

pub fn build_app(db: PgPool, jwt: JwtConfig) -> Router {
    let state = AppState { db, jwt };

    let auth_router = auth_routes::router(state.clone());
    let cpanel_router =
        cpanel_routes::router(state.clone()).layer(middleware::from_fn(auth_mw::require_auth));
    let blogs_router =
        blog_routes::router(state.clone()).layer(middleware::from_fn(auth_mw::require_admin));

    Router::new()
        .nest("/auth", auth_router)
        .nest("/cpanel", cpanel_router)
        .nest("/blogs", blogs_router)
        // Base auth context: parses JWT if present and attaches UserContext
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_mw::with_auth_context,
        ))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
