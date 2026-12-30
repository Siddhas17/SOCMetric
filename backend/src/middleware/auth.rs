use crate::errors::AppError;
use crate::repositories::UserRepository;
use crate::utils::jwt::verify_token;
use crate::AppState;
use axum::{async_trait, extract::FromRequestParts, http::request::Parts};
use std::fmt;
use uuid::Uuid;

/// Restricted session identity permitted ONLY on the password-rotation allowlist
/// (`/auth/me`, `/auth/change-password`, `/auth/logout`) when `must_change_password = true`.
#[derive(Clone)]
pub struct RestrictedSessionUser {
    pub id: Uuid,
    pub username: String,
    pub roles: Vec<String>,
    pub jti: String,
    pub token_version: i32,
    pub exp: i64,
    pub must_change_password: bool,
    pub raw_token: String,
}

impl fmt::Debug for RestrictedSessionUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestrictedSessionUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("roles", &self.roles)
            .field("jti", &self.jti)
            .field("token_version", &self.token_version)
            .field("exp", &self.exp)
            .field("must_change_password", &self.must_change_password)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Full authenticated session identity required for all protected application resources.
/// Unconditionally rejects sessions where `must_change_password = true`, including `ADMIN`.
#[derive(Clone)]
pub struct AuthenticatedUser {
    pub id: Uuid,
    pub username: String,
    pub roles: Vec<String>,
    pub jti: String,
    pub token_version: i32,
    pub exp: i64,
    pub raw_token: String,
}

impl fmt::Debug for AuthenticatedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("roles", &self.roles)
            .field("jti", &self.jti)
            .field("token_version", &self.token_version)
            .field("exp", &self.exp)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

impl AuthenticatedUser {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles
            .iter()
            .any(|r| r.eq_ignore_ascii_case(role) || r == "ADMIN")
    }

    pub fn require_role(&self, role: &str) -> Result<(), AppError> {
        if self.has_role(role) {
            Ok(())
        } else {
            Err(AppError::Forbidden(format!(
                "Access denied: Requires role '{}'",
                role
            )))
        }
    }

    pub fn require_any_role(&self, roles: &[&str]) -> Result<(), AppError> {
        if roles.iter().any(|r| self.has_role(r)) {
            Ok(())
        } else {
            Err(AppError::Forbidden(format!(
                "Access denied: Requires one of roles: {:?}",
                roles
            )))
        }
    }
}

async fn verify_active_session(
    parts: &mut Parts,
    state: &AppState,
) -> Result<RestrictedSessionUser, AppError> {
    let auth_header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("Missing Authorization header".to_string()))?;

    if !auth_header.starts_with("Bearer ") {
        return Err(AppError::Unauthorized(
            "Invalid Authorization format. Expected 'Bearer <token>'".to_string(),
        ));
    }

    let token = &auth_header["Bearer ".len()..];
    let claims = verify_token(token, &state.config.jwt.secret)?;

    let id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Unauthorized("Invalid user ID in token claims".to_string()))?;

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    // 1. Check if token jti has been explicitly revoked (e.g. via logout or rotation)
    if UserRepository::is_token_revoked(&pool, &claims.jti).await? {
        return Err(AppError::Unauthorized(
            "Access token has been revoked. Please log in again.".to_string(),
        ));
    }

    // 2. Query user from database for current status, token_version, and must_change_password
    let (user, current_roles) = UserRepository::find_by_id(&pool, id)
        .await?
        .ok_or_else(|| AppError::Unauthorized("User account no longer exists".to_string()))?;

    // 3. Check account activation
    if !user.is_active {
        return Err(AppError::Unauthorized(
            "Account has been deactivated. Please contact an administrator.".to_string(),
        ));
    }

    // 4. Check token version (invalidated upon password change, role change, deactivation, or global logout)
    if claims.ver != user.token_version {
        return Err(AppError::Unauthorized(
            "Session has been invalidated. Please log in again.".to_string(),
        ));
    }

    Ok(RestrictedSessionUser {
        id,
        username: user.username,
        roles: current_roles,
        jti: claims.jti,
        token_version: user.token_version,
        exp: claims.exp,
        must_change_password: user.must_change_password,
        raw_token: token.to_string(),
    })
}

#[async_trait]
impl FromRequestParts<AppState> for RestrictedSessionUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        verify_active_session(parts, state).await
    }
}

#[async_trait]
impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = verify_active_session(parts, state).await?;

        // Server-side enforcement independent of role (ADMIN cannot bypass)
        if session.must_change_password {
            return Err(AppError::PasswordChangeRequired(
                "Mandatory password rotation is required before accessing SOC resources."
                    .to_string(),
            ));
        }

        Ok(AuthenticatedUser {
            id: session.id,
            username: session.username,
            roles: session.roles,
            jti: session.jti,
            token_version: session.token_version,
            exp: session.exp,
            raw_token: session.raw_token,
        })
    }
}
