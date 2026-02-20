use axum::{
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::Response,
};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::jwt;

#[derive(Debug, Clone)]
pub struct UserContext {
    pub user_id: Option<Uuid>,
    pub role: String, // "anonymous" | "user" | "admin"
}

pub async fn with_auth_context(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let mut ctx = UserContext {
        user_id: None,
        role: "anonymous".to_string(),
    };

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if let Some(h) = auth_header {
        // Expect: "Bearer <token>"
        let mut parts = h.split_whitespace();
        let scheme = parts.next().unwrap_or("");
        let token = parts.next().unwrap_or("");

        if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
            let claims = jwt::verify_access_token(&state.jwt, token)
                .map_err(|_| StatusCode::UNAUTHORIZED)?;
            let user_id = Uuid::parse_str(&claims.sub).map_err(|_| StatusCode::UNAUTHORIZED)?;

            ctx.user_id = Some(user_id);
            ctx.role = claims.role;
        } else {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }

    req.extensions_mut().insert(ctx);
    Ok(next.run(req).await)
}

// Requires any logged-in user
pub async fn require_auth(req: Request, next: Next) -> Result<Response<Body>, StatusCode> {
    let ctx = req
        .extensions()
        .get::<UserContext>()
        .cloned()
        .unwrap_or(UserContext {
            user_id: None,
            role: "anonymous".to_string(),
        });

    if ctx.user_id.is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}

// Requires admin role
pub async fn require_admin(req: Request, next: Next) -> Result<Response<Body>, StatusCode> {
    let ctx = req
        .extensions()
        .get::<UserContext>()
        .cloned()
        .unwrap_or(UserContext {
            user_id: None,
            role: "anonymous".to_string(),
        });

    if ctx.user_id.is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if ctx.role != "admin" {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}
