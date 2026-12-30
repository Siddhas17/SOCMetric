use crate::errors::AppError;
use crate::utils::crypto::is_bootstrap_demonstration_password;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;
use validator::Validate;

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 128;

#[derive(Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub full_name: String,
    pub is_active: bool,
    pub failed_login_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub token_version: i32,
    pub must_change_password: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("full_name", &self.full_name)
            .field("is_active", &self.is_active)
            .field("failed_login_attempts", &self.failed_login_attempts)
            .field("locked_until", &self.locked_until)
            .field("last_login_at", &self.last_login_at)
            .field("token_version", &self.token_version)
            .field("must_change_password", &self.must_change_password)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub full_name: String,
    pub is_active: bool,
    pub roles: Vec<String>,
    pub must_change_password: bool,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl User {
    pub fn to_response(&self, roles: Vec<String>) -> UserResponse {
        UserResponse {
            id: self.id,
            username: self.username.clone(),
            email: self.email.clone(),
            full_name: self.full_name.clone(),
            is_active: self.is_active,
            roles,
            must_change_password: self.must_change_password,
            last_login_at: self.last_login_at,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Role {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub permissions: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocRole {
    Admin,
    SocManager,
    SecurityAnalyst,
    Viewer,
}

impl SocRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            SocRole::Admin => "ADMIN",
            SocRole::SocManager => "SOC_MANAGER",
            SocRole::SecurityAnalyst => "SECURITY_ANALYST",
            SocRole::Viewer => "VIEWER",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "ADMIN" => Some(SocRole::Admin),
            "SOC_MANAGER" => Some(SocRole::SocManager),
            "SECURITY_ANALYST" => Some(SocRole::SecurityAnalyst),
            "VIEWER" => Some(SocRole::Viewer),
            _ => None,
        }
    }
}

#[derive(Clone, Deserialize, Validate)]
pub struct LoginRequest {
    #[serde(alias = "username")]
    #[validate(length(min = 3, message = "Username or email is required"))]
    pub username_or_email: String,
    #[validate(length(min = 6, max = 128, message = "Password length is invalid"))]
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username_or_email", &self.username_or_email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub token_type: String,
    pub expires_at: i64,
    pub must_change_password: bool,
    pub user: UserResponse,
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("must_change_password", &self.must_change_password)
            .field("user", &self.user)
            .finish()
    }
}

#[derive(Clone, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(length(
        min = 3,
        max = 32,
        message = "Username must be between 3 and 32 characters"
    ))]
    pub username: String,
    #[validate(email(message = "Invalid email address format"))]
    pub email: String,
    #[validate(length(
        min = 12,
        max = 128,
        message = "Password must be between 12 and 128 characters"
    ))]
    pub password: String,
    #[validate(length(min = 2, max = 64, message = "Full name is required"))]
    pub full_name: String,
    pub role: Option<String>,
}

impl fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("full_name", &self.full_name)
            .field("role", &self.role)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserStatusRequest {
    pub is_active: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserRolesRequest {
    pub roles: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SetupStatusResponse {
    pub setup_required: bool,
    pub message: String,
}

#[derive(Clone, Validate)]
pub struct SetupAdminInput {
    #[validate(length(
        min = 3,
        max = 32,
        message = "Username must be between 3 and 32 characters"
    ))]
    pub username: String,
    #[validate(email(message = "Invalid email address format"))]
    pub email: String,
    #[validate(length(
        min = 12,
        max = 128,
        message = "Password must be between 12 and 128 characters"
    ))]
    pub password: String,
    pub confirm_password: String,
    #[validate(length(min = 2, max = 64, message = "Full name is required"))]
    pub full_name: String,
}

impl fmt::Debug for SetupAdminInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupAdminInput")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("confirm_password", &"[REDACTED]")
            .field("full_name", &self.full_name)
            .finish()
    }
}

#[derive(Clone, Deserialize, Validate)]
pub struct ChangePasswordRequest {
    pub current_password: Option<String>,
    #[validate(length(
        min = 12,
        max = 128,
        message = "New password must be between 12 and 128 characters"
    ))]
    pub new_password: String,
    pub confirm_password: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordRequest")
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("new_password", &"[REDACTED]")
            .field("confirm_password", &"[REDACTED]")
            .finish()
    }
}

/// Centralized password policy enforced uniformly across onboarding CLI, registration, and password rotation.
pub fn validate_password_policy(
    password: &str,
    username: Option<&str>,
    email: Option<&str>,
) -> Result<(), AppError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::Validation(format!(
            "Password must not exceed {} UTF-8 bytes.",
            MAX_PASSWORD_BYTES
        )));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::Validation(format!(
            "Password must be at least {} characters in length.",
            MIN_PASSWORD_CHARS
        )));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(
            "Password must not contain control characters.".to_string(),
        ));
    }

    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());

    if !has_upper || !has_lower || !has_digit || !has_special {
        return Err(AppError::Validation(
            "Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character.".to_string(),
        ));
    }

    let pw_lower = password.to_ascii_lowercase();
    if let Some(uname) = username.map(str::trim).filter(|s| s.len() >= 3) {
        if pw_lower.contains(&uname.to_ascii_lowercase()) {
            return Err(AppError::Validation(
                "Password must not contain your username.".to_string(),
            ));
        }
    }
    if let Some(local_part) = email
        .and_then(|e| e.trim().split('@').next())
        .map(str::trim)
        .filter(|s| s.len() >= 3)
    {
        if pw_lower.contains(&local_part.to_ascii_lowercase()) {
            return Err(AppError::Validation(
                "Password must not contain your email identifier.".to_string(),
            ));
        }
    }

    if is_bootstrap_demonstration_password(password) {
        return Err(AppError::BadRequest(
            "The initial bootstrap demonstration password cannot be used. Please choose a strong, unique passphrase.".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_policy_byte_bounds_and_redaction() {
        // Multi-byte UTF-8 payload exceeding 128 bytes even if character count is smaller
        let multi_byte = format!("Aa1!{}", "é".repeat(65));
        assert!(multi_byte.chars().count() < 128);
        assert!(multi_byte.len() > MAX_PASSWORD_BYTES);
        assert!(validate_password_policy(&multi_byte, None, None).is_err());

        // Username containment check
        assert!(
            validate_password_policy("SecOperator_2026!@#", Some("secoperator"), None).is_err()
        );

        // Email local-part containment check
        assert!(validate_password_policy(
            "BlueTeamLead99!@#",
            None,
            Some("BlueTeamLead@soc.internal")
        )
        .is_err());

        // Valid strong password
        assert!(validate_password_policy(
            "StrongUniquePassphrase2026!@#",
            Some("sec_admin"),
            Some("sec_admin@soc.internal")
        )
        .is_ok());

        // Debug redaction verification
        let login_dbg = format!(
            "{:?}",
            LoginRequest {
                username_or_email: "admin".to_string(),
                password: "SensitiveLoginSecret123!".to_string(),
            }
        );
        assert!(!login_dbg.contains("SensitiveLoginSecret123!"));
        assert!(login_dbg.contains("[REDACTED]"));

        let change_dbg = format!(
            "{:?}",
            ChangePasswordRequest {
                current_password: Some("OldSensitiveSecret123!".to_string()),
                new_password: "NewSensitiveSecret123!".to_string(),
                confirm_password: "NewSensitiveSecret123!".to_string(),
            }
        );
        assert!(!change_dbg.contains("OldSensitiveSecret"));
        assert!(!change_dbg.contains("NewSensitiveSecret"));
    }
}
