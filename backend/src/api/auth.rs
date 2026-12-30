use crate::errors::AppError;
use crate::middleware::{AuthenticatedUser, RestrictedSessionUser};
use crate::models::{
    validate_password_policy, ChangePasswordRequest, LoginRequest, LoginResponse, RegisterRequest,
    SetupStatusResponse, UpdateUserRolesRequest, UpdateUserStatusRequest, UserResponse,
    MAX_PASSWORD_BYTES,
};
use crate::repositories::UserRepository;
use crate::utils::crypto::{hash_password, is_bootstrap_demonstration_password, verify_password};
use crate::utils::jwt::generate_token;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

/// Read-only setup status endpoint (fails closed if system_initialization row is missing/ambiguous).
pub async fn setup_status(State(state): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let setup_required = UserRepository::is_setup_required(&pool).await?;

    let message = if setup_required {
        "Initial administrator configuration is required via the privileged setup CLI.".to_string()
    } else {
        "System is initialized.".to_string()
    };

    Ok((
        StatusCode::OK,
        Json(SetupStatusResponse {
            setup_required,
            message,
        }),
    ))
}

/// Operator Login Handler
pub async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    payload
        .validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    if payload.password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let user_opt = UserRepository::find_by_identifier(&pool, &payload.username_or_email).await?;

    let (user, roles) = match user_opt {
        Some(data) => data,
        None => {
            // Timing attack mitigation: perform dummy verification
            let dummy_hash = "$argon2id$v=19$m=19456,t=2,p=1$c29jc2FsdDIwMjYxMDMw$2j4Y1oVzVq9E5Uq+5k4L7M3P1x8Q9w0I2y4A6c8E0gI";
            let _ = verify_password(&payload.password, dummy_hash);
            return Err(AppError::Unauthorized(
                "Invalid username or password".to_string(),
            ));
        }
    };

    // Check account status
    if !user.is_active {
        UserRepository::record_audit_log(
            &pool,
            Some(user.id),
            "LOGIN_ATTEMPT_INACTIVE",
            "USER",
            Some(&user.id.to_string()),
            None,
            json!({ "reason": "Account is deactivated" }),
        )
        .await?;

        return Err(AppError::Unauthorized(
            "Account has been deactivated. Please contact an administrator.".to_string(),
        ));
    }

    // Check account lockout
    if let Some(locked_until) = user.locked_until {
        if locked_until > Utc::now() {
            UserRepository::record_audit_log(
                &pool,
                Some(user.id),
                "LOGIN_ATTEMPT_LOCKED",
                "USER",
                Some(&user.id.to_string()),
                None,
                json!({ "locked_until": locked_until }),
            )
            .await?;

            return Err(AppError::Unauthorized(format!(
                "Account is temporarily locked due to repeated failed attempts. Please try again after {}",
                locked_until.format("%Y-%m-%d %H:%M:%S UTC")
            )));
        }
    }

    // Verify password (bootstrap demonstration credential is unconditionally rejected)
    let valid = if is_bootstrap_demonstration_password(&payload.password) {
        false
    } else {
        verify_password(&payload.password, &user.password_hash)?
    };
    if !valid {
        let is_locked =
            UserRepository::record_login_failure(&pool, user.id, user.failed_login_attempts)
                .await?;

        UserRepository::record_audit_log(
            &pool,
            Some(user.id),
            "LOGIN_FAILED",
            "USER",
            Some(&user.id.to_string()),
            None,
            json!({ "failed_attempts": user.failed_login_attempts + 1, "is_locked": is_locked }),
        )
        .await?;

        return Err(AppError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    // Successful login
    UserRepository::record_login_success(&pool, user.id).await?;

    let (token, _, expires_at) = generate_token(
        user.id,
        &user.username,
        roles.clone(),
        user.token_version,
        &state.config.jwt.secret,
        state.config.jwt.expiration_hours,
    )?;

    UserRepository::record_audit_log(
        &pool,
        Some(user.id),
        "LOGIN_SUCCESS",
        "USER",
        Some(&user.id.to_string()),
        None,
        json!({ "roles": roles }),
    )
    .await?;

    let response = LoginResponse {
        token,
        token_type: "Bearer".to_string(),
        expires_at,
        must_change_password: user.must_change_password,
        user: user.to_response(roles),
    };

    Ok((StatusCode::OK, Json(response)))
}

/// Secure Logout with Atomic Database-Backed Token Revocation & Audit Persistence
pub async fn logout(
    auth: RestrictedSessionUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let expires_at = DateTime::from_timestamp(auth.exp, 0)
        .ok_or_else(|| AppError::Unauthorized("Invalid token expiration timestamp".to_string()))?;

    UserRepository::logout_tx(&pool, auth.id, &auth.username, &auth.jti, expires_at).await?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "success": true,
            "message": "Successfully logged out. Session and token have been permanently invalidated."
        })),
    ))
}

/// Atomic Change Password Endpoint with Policy Enforcement, Password History & Session Invalidation
pub async fn change_password(
    auth: RestrictedSessionUser,
    State(state): State<AppState>,
    Json(payload): Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    payload
        .validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    if payload.new_password != payload.confirm_password {
        return Err(AppError::BadRequest(
            "New passwords do not match.".to_string(),
        ));
    }

    let current_pw = payload
        .current_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest(
                "Current password is required to change your passphrase.".to_string(),
            )
        })?;

    validate_password_policy(&payload.new_password, Some(&auth.username), None)?;

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let expires_at = DateTime::from_timestamp(auth.exp, 0)
        .ok_or_else(|| AppError::Unauthorized("Invalid token expiration timestamp".to_string()))?;

    UserRepository::rotate_password_tx(
        &pool,
        auth.id,
        current_pw,
        &payload.new_password,
        &auth.jti,
        expires_at,
    )
    .await?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "success": true,
            "message": "Password updated successfully. All existing sessions have been invalidated. Please log in with your new password."
        })),
    ))
}

pub async fn me(
    auth: RestrictedSessionUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let (user, roles) = UserRepository::find_by_id(&pool, auth.id)
        .await?
        .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    Ok((StatusCode::OK, Json(user.to_response(roles))))
}

pub async fn register(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    // Only administrators are authorized to register accounts
    auth.require_role("ADMIN")?;

    payload
        .validate()
        .map_err(|e| AppError::Validation(e.to_string()))?;
    validate_password_policy(
        &payload.password,
        Some(&payload.username),
        Some(&payload.email),
    )?;

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let role_name = payload.role.as_deref().unwrap_or("SECURITY_ANALYST");
    let hashed_pw = hash_password(&payload.password)?;

    let (user, roles) = UserRepository::create_user(&pool, &payload, &hashed_pw, role_name).await?;

    UserRepository::record_audit_log(
        &pool,
        Some(auth.id),
        "USER_CREATED",
        "USER",
        Some(&user.id.to_string()),
        None,
        json!({
            "created_username": user.username,
            "assigned_role": role_name,
            "created_by": auth.username
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(user.to_response(roles))))
}

pub async fn list_users(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    auth.require_any_role(&["ADMIN", "SOC_MANAGER"])?;

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let user_tuples = UserRepository::list_users(&pool).await?;
    let responses: Vec<UserResponse> = user_tuples
        .into_iter()
        .map(|(u, r)| u.to_response(r))
        .collect();

    Ok((StatusCode::OK, Json(responses)))
}

pub async fn update_user_status(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(target_id): Path<Uuid>,
    Json(payload): Json<UpdateUserStatusRequest>,
) -> Result<impl IntoResponse, AppError> {
    auth.require_role("ADMIN")?;

    if auth.id == target_id {
        return Err(AppError::BadRequest(
            "Privilege safety: Cannot deactivate your own administrator account".to_string(),
        ));
    }

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    UserRepository::update_user_status(&pool, target_id, payload.is_active).await?;

    let (updated_user, roles) = UserRepository::find_by_id(&pool, target_id)
        .await?
        .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    UserRepository::record_audit_log(
        &pool,
        Some(auth.id),
        "USER_STATUS_UPDATED",
        "USER",
        Some(&target_id.to_string()),
        None,
        json!({ "new_status_active": payload.is_active, "updated_by": auth.username }),
    )
    .await?;

    Ok((StatusCode::OK, Json(updated_user.to_response(roles))))
}

pub async fn update_user_roles(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(target_id): Path<Uuid>,
    Json(payload): Json<UpdateUserRolesRequest>,
) -> Result<impl IntoResponse, AppError> {
    auth.require_role("ADMIN")?;

    if auth.id == target_id {
        return Err(AppError::BadRequest(
            "Privilege safety: Cannot alter your own assigned roles".to_string(),
        ));
    }

    if payload.roles.is_empty() {
        return Err(AppError::BadRequest(
            "User must have at least one assigned role".to_string(),
        ));
    }

    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let new_roles = UserRepository::update_user_roles(&pool, target_id, &payload.roles).await?;

    let (updated_user, _) = UserRepository::find_by_id(&pool, target_id)
        .await?
        .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    UserRepository::record_audit_log(
        &pool,
        Some(auth.id),
        "USER_ROLES_UPDATED",
        "USER",
        Some(&target_id.to_string()),
        None,
        json!({ "assigned_roles": new_roles, "updated_by": auth.username }),
    )
    .await?;

    Ok((StatusCode::OK, Json(updated_user.to_response(new_roles))))
}
