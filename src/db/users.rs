use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DbUser {
    pub id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub role: String, // "user" | "admin"
}

pub async fn insert_user(
    pool: &PgPool,
    email: &str,
    password_hash: &str,
    role: &str,
) -> anyhow::Result<DbUser> {
    let id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO users (id, email, password_hash, role)
        VALUES ($1, $2, $3, $4)
        RETURNING id, email, password_hash, role
        "#,
    )
    .bind(id)
    .bind(email)
    .bind(password_hash)
    .bind(role)
    .fetch_one(pool)
    .await?;

    Ok(DbUser {
        id: row.get("id"),
        email: row.get("email"),
        password_hash: row.get("password_hash"),
        role: row.get("role"),
    })
}

pub async fn find_user_by_email(pool: &PgPool, email: &str) -> anyhow::Result<Option<DbUser>> {
    let row = sqlx::query(r#"SELECT id, email, password_hash, role FROM users WHERE email = $1"#)
        .bind(email)
        .fetch_optional(pool)
        .await?;

    Ok(row.map(|r| DbUser {
        id: r.get("id"),
        email: r.get("email"),
        password_hash: r.get("password_hash"),
        role: r.get("role"),
    }))
}

pub async fn find_user_by_id(pool: &PgPool, id: Uuid) -> anyhow::Result<Option<DbUser>> {
    let row = sqlx::query(r#"SELECT id, email, password_hash, role FROM users WHERE id = $1"#)
        .bind(id)
        .fetch_optional(pool)
        .await?;

    Ok(row.map(|r| DbUser {
        id: r.get("id"),
        email: r.get("email"),
        password_hash: r.get("password_hash"),
        role: r.get("role"),
    }))
}
