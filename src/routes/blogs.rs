use axum::{Json, Router, routing::post};
use serde::{Deserialize, Serialize};

use crate::app::AppState;

#[derive(Deserialize)]
pub struct CreateBlogReq {
    pub title: String,
    pub content: String,
}

#[derive(Serialize)]
pub struct CreateBlogResp {
    pub ok: bool,
    pub message: String,
}

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", post(create_blog))
        .with_state(state)
}

pub async fn create_blog(
    Json(req): Json<CreateBlogReq>,
) -> Result<Json<CreateBlogResp>, axum::http::StatusCode> {
    // TODO: Insert into DB (blogs table), include author/admin id, timestamps, slug, etc.
    Ok(Json(CreateBlogResp {
        ok: true,
        message: format!("Blog created: {}", req.title),
    }))
}
