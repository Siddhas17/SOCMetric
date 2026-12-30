use crate::errors::AppError;
use crate::models::{
    validate_password_policy, RegisterRequest, SetupAdminInput, User, UserResponse,
};
use crate::utils::crypto::{hash_password, is_bootstrap_demonstration_password, verify_password};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct SetupCompletedRow {
    id: Uuid,
    username: String,
    email: String,
    full_name: String,
    is_active: bool,
    #[allow(dead_code)]
    failed_login_attempts: i32,
    #[allow(dead_code)]
    locked_until: Option<DateTime<Utc>>,
    last_login_at: Option<DateTime<Utc>>,
    #[allow(dead_code)]
    token_version: i32,
    must_change_password: bool,
    created_at: DateTime<Utc>,
    #[allow(dead_code)]
    updated_at: DateTime<Utc>,
}

pub struct UserRepository;

impl UserRepository {
    pub async fn find_by_identifier(
        pool: &PgPool,
        identifier: &str,
    ) -> Result<Option<(User, Vec<String>)>, AppError> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, username, email, password_hash, full_name, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   token_version, must_change_password, created_at, updated_at
            FROM users
            WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)
            "#,
        )
        .bind(identifier)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        if let Some(user) = user {
            let roles = Self::get_user_roles(pool, user.id).await?;
            Ok(Some((user, roles)))
        } else {
            Ok(None)
        }
    }

    pub async fn find_by_id(
        pool: &PgPool,
        user_id: Uuid,
    ) -> Result<Option<(User, Vec<String>)>, AppError> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, username, email, password_hash, full_name, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   token_version, must_change_password, created_at, updated_at
            FROM users
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        if let Some(user) = user {
            let roles = Self::get_user_roles(pool, user.id).await?;
            Ok(Some((user, roles)))
        } else {
            Ok(None)
        }
    }

    pub async fn get_user_roles(pool: &PgPool, user_id: Uuid) -> Result<Vec<String>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT r.name
            FROM roles r
            JOIN user_roles ur ON ur.role_id = r.id
            WHERE ur.user_id = $1
            ORDER BY r.name
            "#,
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        let roles: Vec<String> = rows.into_iter().map(|r| r.get("name")).collect();
        Ok(roles)
    }

    pub async fn create_user(
        pool: &PgPool,
        req: &RegisterRequest,
        password_hash: &str,
        role_name: &str,
    ) -> Result<(User, Vec<String>), AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($2))",
        )
        .bind(&req.username)
        .bind(&req.email)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        if exists {
            return Err(AppError::BadRequest(
                "A user with this username or email already exists".to_string(),
            ));
        }

        let user = sqlx::query_as::<_, User>(
            r#"
            INSERT INTO users (username, email, password_hash, full_name, is_active, token_version, must_change_password)
            VALUES ($1, $2, $3, $4, true, 1, false)
            RETURNING id, username, email, password_hash, full_name, is_active,
                      failed_login_attempts, locked_until, last_login_at,
                      token_version, must_change_password, created_at, updated_at
            "#,
        )
        .bind(&req.username)
        .bind(&req.email)
        .bind(password_hash)
        .bind(&req.full_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        sqlx::query("INSERT INTO user_password_history (user_id, password_hash) VALUES ($1, $2)")
            .bind(user.id)
            .bind(password_hash)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        let role_id =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM roles WHERE UPPER(name) = UPPER($1)")
                .bind(role_name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(AppError::Database)?
                .ok_or_else(|| {
                    AppError::NotFound(format!("Role '{}' does not exist", role_name))
                })?;

        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok((user, vec![role_name.to_uppercase()]))
    }

    pub async fn list_users(pool: &PgPool) -> Result<Vec<(User, Vec<String>)>, AppError> {
        let users = sqlx::query_as::<_, User>(
            r#"
            SELECT id, username, email, password_hash, full_name, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   token_version, must_change_password, created_at, updated_at
            FROM users
            ORDER BY created_at ASC
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        let mut result = Vec::new();
        for user in users {
            let roles = Self::get_user_roles(pool, user.id).await?;
            result.push((user, roles));
        }

        Ok(result)
    }

    pub async fn record_login_success(pool: &PgPool, user_id: Uuid) -> Result<(), AppError> {
        sqlx::query(
            r#"
            UPDATE users
            SET failed_login_attempts = 0,
                locked_until = NULL,
                last_login_at = $1,
                updated_at = $1
            WHERE id = $2
            "#,
        )
        .bind(Utc::now())
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(())
    }

    pub async fn record_login_failure(
        pool: &PgPool,
        user_id: Uuid,
        current_failed: i32,
    ) -> Result<bool, AppError> {
        let new_failed = current_failed + 1;
        let locked_until = if new_failed >= 5 {
            Some(Utc::now() + Duration::minutes(15))
        } else {
            None
        };

        sqlx::query(
            r#"
            UPDATE users
            SET failed_login_attempts = $1,
                locked_until = $2,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $3
            "#,
        )
        .bind(new_failed)
        .bind(locked_until)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(locked_until.is_some())
    }

    pub async fn update_user_status(
        pool: &PgPool,
        user_id: Uuid,
        is_active: bool,
    ) -> Result<(), AppError> {
        let rows_affected = sqlx::query(
            r#"
            UPDATE users
            SET is_active = $1,
                token_version = token_version + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            "#,
        )
        .bind(is_active)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(AppError::Database)?
        .rows_affected();

        if rows_affected == 0 {
            Err(AppError::NotFound("User not found".to_string()))
        } else {
            Ok(())
        }
    }

    pub async fn update_user_roles(
        pool: &PgPool,
        user_id: Uuid,
        role_names: &[String],
    ) -> Result<Vec<String>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let rows_affected = sqlx::query(
            "UPDATE users SET token_version = token_version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?
        .rows_affected();

        if rows_affected == 0 {
            return Err(AppError::NotFound("User not found".to_string()));
        }

        sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        let mut assigned = Vec::new();
        for role_name in role_names {
            let role_opt =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM roles WHERE UPPER(name) = UPPER($1)")
                    .bind(role_name)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(AppError::Database)?;

            if let Some(role_id) = role_opt {
                sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
                    .bind(user_id)
                    .bind(role_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(AppError::Database)?;
                assigned.push(role_name.to_uppercase());
            } else {
                return Err(AppError::BadRequest(format!(
                    "Role '{}' does not exist",
                    role_name
                )));
            }
        }

        tx.commit().await.map_err(AppError::Database)?;
        Ok(assigned)
    }

    pub async fn record_revoked_token(
        pool: &PgPool,
        user_id: Uuid,
        jti: &str,
        reason: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO revoked_tokens (user_id, jti, reason, expires_at)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (jti) DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(jti)
        .bind(reason)
        .bind(expires_at)
        .execute(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(())
    }

    pub async fn is_token_revoked(pool: &PgPool, jti: &str) -> Result<bool, AppError> {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM revoked_tokens WHERE jti = $1)",
        )
        .bind(jti)
        .fetch_one(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(exists)
    }

    pub async fn check_password_history(
        pool: &PgPool,
        user_id: Uuid,
        new_password: &str,
    ) -> Result<bool, AppError> {
        if is_bootstrap_demonstration_password(new_password) {
            return Ok(true);
        }

        let rows = sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM user_password_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT 10",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        for old_hash in rows {
            if verify_password(new_password, &old_hash)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Atomically rotates password, increments token_version, clears must_change_password,
    /// archives new hash in history, revokes active JTI with exact JWT expiration, and logs audit event.
    pub async fn rotate_password_tx(
        pool: &PgPool,
        user_id: Uuid,
        current_password: &str,
        new_password: &str,
        jti: &str,
        token_expires_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, username, email, password_hash, full_name, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   token_version, must_change_password, created_at, updated_at
            FROM users
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::Database)?
        .ok_or_else(|| AppError::Unauthorized("User account no longer exists".to_string()))?;

        if !user.is_active {
            return Err(AppError::Unauthorized(
                "Account has been deactivated. Please contact an administrator.".to_string(),
            ));
        }

        if current_password.len() > crate::models::MAX_PASSWORD_BYTES
            || !verify_password(current_password, &user.password_hash)?
        {
            return Err(AppError::Unauthorized(
                "Current password is incorrect.".to_string(),
            ));
        }

        validate_password_policy(new_password, Some(&user.username), Some(&user.email))?;

        let history_hashes = sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM user_password_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT 10",
        )
        .bind(user.id)
        .fetch_all(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        for old_hash in history_hashes {
            if verify_password(new_password, &old_hash)? {
                return Err(AppError::BadRequest(
                    "Password has been used previously. Please choose a new, unique passphrase."
                        .to_string(),
                ));
            }
        }

        let new_hash = hash_password(new_password)?;

        sqlx::query(
            r#"
            UPDATE users
            SET password_hash = $1,
                token_version = token_version + 1,
                must_change_password = false,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            "#,
        )
        .bind(&new_hash)
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        sqlx::query("INSERT INTO user_password_history (user_id, password_hash) VALUES ($1, $2)")
            .bind(user.id)
            .bind(&new_hash)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        sqlx::query(
            r#"
            INSERT INTO revoked_tokens (user_id, jti, reason, expires_at)
            VALUES ($1, $2, 'PASSWORD_CHANGED', $3)
            ON CONFLICT (jti) DO NOTHING
            "#,
        )
        .bind(user.id)
        .bind(jti)
        .bind(token_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        Self::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "PASSWORD_CHANGED",
            "USER",
            Some(&user.id.to_string()),
            None,
            json!({ "username": user.username }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;
        Ok(())
    }

    /// Atomically revokes the session token JTI and records the LOGOUT audit event.
    pub async fn logout_tx(
        pool: &PgPool,
        user_id: Uuid,
        username: &str,
        jti: &str,
        token_expires_at: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        sqlx::query(
            r#"
            INSERT INTO revoked_tokens (user_id, jti, reason, expires_at)
            VALUES ($1, $2, 'LOGOUT', $3)
            ON CONFLICT (jti) DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(jti)
        .bind(token_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        Self::record_audit_log_tx(
            &mut tx,
            Some(user_id),
            "LOGOUT",
            "USER",
            Some(&user_id.to_string()),
            None,
            json!({ "username": username, "jti": jti }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;
        Ok(())
    }

    /// Queries authoritative singleton `system_initialization` state. Fails closed if missing.
    pub async fn is_setup_required(pool: &PgPool) -> Result<bool, AppError> {
        let is_initialized_opt = sqlx::query_scalar::<_, bool>(
            "SELECT is_initialized FROM system_initialization WHERE id = TRUE",
        )
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        match is_initialized_opt {
            Some(is_initialized) => Ok(!is_initialized),
            None => Err(AppError::Internal(
                "System initialization state row is missing; failing closed.".to_string(),
            )),
        }
    }

    /// Performs privileged one-time administrator onboarding via the SECURITY DEFINER DB function.
    /// Must only be called using the dedicated setup database role (`soc_setup` / `soc_setup_test`).
    pub async fn setup_initial_admin(
        pool: &PgPool,
        req: &SetupAdminInput,
    ) -> Result<(UserResponse, Vec<String>), AppError> {
        if req.password != req.confirm_password {
            return Err(AppError::BadRequest("Passwords do not match.".to_string()));
        }

        validate_password_policy(&req.password, Some(&req.username), Some(&req.email))?;

        // Check existing bootstrap admin password history via Argon2id in Rust before invoking DB setup
        let bootstrap_id_opt = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE LOWER(username) = 'admin' AND LOWER(email) = 'admin@soc.internal'",
        )
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        if let Some(bootstrap_id) = bootstrap_id_opt {
            if Self::check_password_history(pool, bootstrap_id, &req.password).await? {
                return Err(AppError::BadRequest(
                    "Password has been used previously. Please choose a new, unique passphrase."
                        .to_string(),
                ));
            }
        }

        let hashed_pw = hash_password(&req.password)?;

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let row_res = sqlx::query_as::<_, SetupCompletedRow>(
            r#"
            SELECT id, username, email, full_name, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   token_version, must_change_password, created_at, updated_at
            FROM execute_initial_admin_setup($1, $2, $3, $4)
            "#,
        )
        .bind(req.username.trim())
        .bind(req.email.trim())
        .bind(req.full_name.trim())
        .bind(&hashed_pw)
        .fetch_one(&mut *tx)
        .await;

        let row = match row_res {
            Ok(r) => r,
            Err(err) => {
                if let Some(db_err) = err.as_database_error() {
                    let code = db_err.code().map(|c| c.to_string()).unwrap_or_default();
                    let msg = db_err.message().to_string();
                    match code.as_str() {
                        "SOC01" => return Err(AppError::Forbidden(msg)),
                        "SOC02" => return Err(AppError::Conflict(msg)),
                        "SOC03" => return Err(AppError::BadRequest(msg)),
                        "SOC04" => return Err(AppError::Forbidden(msg)),
                        _ => {}
                    }
                }
                return Err(AppError::Database(err));
            }
        };

        tx.commit().await.map_err(AppError::Database)?;

        let roles = vec!["ADMIN".to_string()];
        let user_resp = UserResponse {
            id: row.id,
            username: row.username,
            email: row.email,
            full_name: row.full_name,
            is_active: row.is_active,
            roles: roles.clone(),
            must_change_password: row.must_change_password,
            last_login_at: row.last_login_at,
            created_at: row.created_at,
        };

        Ok((user_resp, roles))
    }

    pub async fn cleanup_expired_revoked_tokens(pool: &PgPool) -> Result<u64, AppError> {
        let rows_affected =
            sqlx::query("DELETE FROM revoked_tokens WHERE expires_at < CURRENT_TIMESTAMP")
                .execute(pool)
                .await
                .map_err(AppError::Database)?
                .rows_affected();

        Ok(rows_affected)
    }

    pub async fn record_audit_log(
        pool: &PgPool,
        user_id: Option<Uuid>,
        action: &str,
        entity_type: &str,
        entity_id: Option<&str>,
        ip_address: Option<&str>,
        details: serde_json::Value,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address, details)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(user_id)
        .bind(action)
        .bind(entity_type)
        .bind(entity_id)
        .bind(ip_address)
        .bind(details)
        .execute(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(())
    }

    pub async fn record_audit_log_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: Option<Uuid>,
        action: &str,
        entity_type: &str,
        entity_id: Option<&str>,
        ip_address: Option<&str>,
        details: serde_json::Value,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address, details)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(user_id)
        .bind(action)
        .bind(entity_type)
        .bind(entity_id)
        .bind(ip_address)
        .bind(details)
        .execute(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(())
    }
}
