use axum::{Json, Router, extract::State, routing::post};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    app::AppState,
    auth::{jwt, password, refresh},
    db,
};

#[derive(Deserialize)]
pub struct RegisterReq {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct RefreshReq {
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct LogoutReq {
    pub refresh_token: String,
}

#[derive(Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/refresh", post(refresh_tokens))
        .route("/logout", post(logout))
        .with_state(state)
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterReq>,
) -> Result<Json<serde_json::Value>, axum::http::StatusCode> {
    let hash = password::hash_password(&req.password)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let user = db::users::insert_user(&state.db, &req.email, &hash, "user")
        .await
        .map_err(|_| axum::http::StatusCode::CONFLICT)?;

    Ok(Json(serde_json::json!({
        "id": user.id,
        "email": user.email,
        "role": user.role
    })))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginReq>,
) -> Result<Json<TokenPair>, axum::http::StatusCode> {
    let user = db::users::find_user_by_email(&state.db, &req.email)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    let ok = password::verify_password(&req.password, &user.password_hash)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    if !ok {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }

    let access_token = jwt::mint_access_token(&state.jwt, user.id, &user.role)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let refresh_token = refresh::new_refresh_token();
    refresh::store_refresh_token(&state, user.id, &refresh_token)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(TokenPair {
        access_token,
        refresh_token,
    }))
}

pub async fn refresh_tokens(
    State(state): State<AppState>,
    Json(req): Json<RefreshReq>,
) -> Result<Json<TokenPair>, axum::http::StatusCode> {
    let hash = refresh::hash_refresh_token(&req.refresh_token);

    let row = db::refresh_tokens::find_valid_by_hash(&state.db, &hash)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    // Rotation: revoke old, issue new
    db::refresh_tokens::revoke(&state.db, row.id)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let user = db::users::find_user_by_id(&state.db, row.user_id)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    let access_token = jwt::mint_access_token(&state.jwt, user.id, &user.role)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let new_refresh = refresh::new_refresh_token();
    refresh::store_refresh_token(&state, user.id, &new_refresh)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(TokenPair {
        access_token,
        refresh_token: new_refresh,
    }))
}

pub async fn logout(
    State(state): State<AppState>,
    Json(req): Json<LogoutReq>,
) -> Result<(), axum::http::StatusCode> {
    let hash = refresh::hash_refresh_token(&req.refresh_token);

    if let Some(row) = db::refresh_tokens::find_valid_by_hash(&state.db, &hash)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    {
        db::refresh_tokens::revoke(&state.db, row.id)
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    Ok(())
}
