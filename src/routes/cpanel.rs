use axum::{Extension, Json, Router, extract::State, routing::get};
use serde::Serialize;

use crate::{app::AppState, auth::middleware::UserContext, db};

#[derive(Serialize)]
pub struct MeResp {
    pub id: String,
    pub email: String,
    pub role: String,
}

pub fn router(state: AppState) -> Router<AppState> {
    Router::new().route("/me", get(me)).with_state(state)
}

pub async fn me(
    State(state): State<AppState>,
    Extension(ctx): Extension<UserContext>,
) -> Result<Json<MeResp>, axum::http::StatusCode> {
    let user_id = ctx.user_id.ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    let user = db::users::find_user_by_id(&state.db, user_id)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    Ok(Json(MeResp {
        id: user.id.to_string(),
        email: user.email,
        role: user.role,
    }))
}
