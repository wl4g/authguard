//! Principal-owned TOTP persistence view.

#[derive(Clone, sqlx::FromRow)]
pub struct TotpCredential {
    #[sqlx(try_from = "uuid::Uuid")]
    pub id: String,
    pub secret_data: String,
}
