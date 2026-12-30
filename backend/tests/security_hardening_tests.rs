mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::Utc;
use common::{
    cleanup_orphan_test_schemas, load_isolated_test_env, validate_ephemeral_schema_ident,
    with_test_sandbox, TestSandbox,
};
use serde_json::json;
use soc_backend::errors::AppError;
use soc_backend::models::{RegisterRequest, SetupAdminInput};
use soc_backend::repositories::UserRepository;
use soc_backend::utils::crypto::hash_password;
use sqlx::{postgres::PgPoolOptions, Row};
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_sec_admin(sandbox: &TestSandbox) -> (&'static str, &'static str) {
    let username = "sec_test_admin";
    let password = "SecAdminPass2026!@#";
    sandbox
        .complete_setup_as_setup_role(
            username,
            "sec_test_admin@soc.internal",
            "Sec Test Admin",
            password,
        )
        .await;
    (username, password)
}

async fn get_admin_token(sandbox: &TestSandbox) -> String {
    let (admin_user, admin_pass) = setup_sec_admin(sandbox).await;

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "username_or_email": admin_user,
                "password": admin_pass
            }))
            .unwrap(),
        ))
        .unwrap();

    let res = sandbox.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    body["token"]
        .as_str()
        .expect("Token must exist")
        .to_string()
}

#[tokio::test]
async fn test_token_revocation_on_logout() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        let me_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/me")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_res.status(), StatusCode::OK);

        let logout_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/logout")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::OK);

        let me_again_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/me")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_again_res.status(), StatusCode::UNAUTHORIZED);
    })
    .await;
}

#[tokio::test]
async fn test_session_invalidation_on_role_change() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        let suffix = Uuid::new_v4().to_string()[..8].to_string();
        let username = format!("temp_admin_{}", suffix);
        let email = format!("{}@soc.internal", username);
        let password = "InitialAdminPass123!@#";

        let reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": username,
                            "email": email,
                            "password": password,
                            "full_name": "Temporary Admin",
                            "role": "ADMIN"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);
        let reg_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reg_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let temp_user_id = reg_body["id"].as_str().unwrap().to_string();

        let login_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let login_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let temp_admin_token = login_body["token"].as_str().unwrap().to_string();

        let users_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/users")
                    .header("authorization", format!("Bearer {}", temp_admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(users_res.status(), StatusCode::OK);

        let demote_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/v1/users/{}/roles", temp_user_id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "roles": ["VIEWER"] })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(demote_res.status(), StatusCode::OK);

        let unauth_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/users")
                    .header("authorization", format!("Bearer {}", temp_admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);
    })
    .await;
}

#[tokio::test]
async fn test_session_invalidation_on_deactivation() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        let suffix = Uuid::new_v4().to_string()[..8].to_string();
        let username = format!("analyst_deact_{}", suffix);
        let email = format!("{}@soc.internal", username);
        let password = "SecureAnalystPass123!@#";

        let reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": username,
                            "email": email,
                            "password": password,
                            "full_name": "Deactivation Test Analyst",
                            "role": "SECURITY_ANALYST"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);
        let reg_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reg_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let target_id = reg_body["id"].as_str().unwrap().to_string();

        let login_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let login_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let analyst_token = login_body["token"].as_str().unwrap().to_string();

        let deact_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/users/{}/status", target_id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "is_active": false })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deact_res.status(), StatusCode::OK);

        let blocked_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/me")
                    .header("authorization", format!("Bearer {}", analyst_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_res.status(), StatusCode::UNAUTHORIZED);
    })
    .await;
}

#[tokio::test]
async fn test_session_invalidation_on_password_change_and_exact_jti_revocation() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        let suffix = Uuid::new_v4().to_string()[..8].to_string();
        let username = format!("pwd_test_{}", suffix);
        let email = format!("{}@soc.internal", username);
        let initial_password = "OldInitialPassword123!@#";
        let new_password = "BrandNewSuperSecretPassword2026!@#";

        let reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": username,
                            "email": email,
                            "password": initial_password,
                            "full_name": "Password Invalidation User",
                            "role": "SECURITY_ANALYST"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);

        let login_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": initial_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let login_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let active_token = login_body["token"].as_str().unwrap().to_string();

        // Rotation missing current_password must be rejected even if flagged
        let missing_current = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", active_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "new_password": new_password,
                            "confirm_password": new_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_current.status(), StatusCode::BAD_REQUEST);

        let change_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", active_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": initial_password,
                            "new_password": new_password,
                            "confirm_password": new_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(change_res.status(), StatusCode::OK);

        // Old token rejected (revoked_tokens + token_version)
        let old_token_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/me")
                    .header("authorization", format!("Bearer {}", active_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_token_res.status(), StatusCode::UNAUTHORIZED);

        // Revoked token row recorded atomically with PASSWORD_CHANGED reason
        let pool = sandbox.runtime_pool().await;
        let revoked_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoked_tokens WHERE reason = 'PASSWORD_CHANGED'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(revoked_count, 1);

        let old_pw_login = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": initial_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_pw_login.status(), StatusCode::UNAUTHORIZED);

        let new_pw_login = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": new_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new_pw_login.status(), StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn test_password_reuse_and_consistent_policy_across_setup_register_and_change() {
    with_test_sandbox(|sandbox| async move {
        // 1. Setup rejects demonstration password & policy violations before sealing
        let bad_setup = UserRepository::setup_initial_admin(
            &sandbox.setup_pool,
            &SetupAdminInput {
                username: "sec_admin".to_string(),
                email: "sec_admin@soc.internal".to_string(),
                password: "Admin@SOC2026!".to_string(),
                confirm_password: "Admin@SOC2026!".to_string(),
                full_name: "Sec Admin".to_string(),
            },
        )
        .await;
        assert!(bad_setup.is_err());
        assert!(UserRepository::is_setup_required(&sandbox.setup_pool)
            .await
            .unwrap());

        let admin_token = get_admin_token(&sandbox).await;

        // 2. Register also rejects bootstrap demonstration password
        let demo_reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": "bad_demo_user",
                            "email": "baddemo@soc.internal",
                            "password": "Admin@SOC2026!",
                            "full_name": "Bad Demo User",
                            "role": "SECURITY_ANALYST"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(demo_reg_res.status(), StatusCode::BAD_REQUEST);

        // 3. Register rejects password > 128 bytes
        let over_128 = format!("Aa1!{}", "x".repeat(126));
        assert!(over_128.len() > 128);
        let long_reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": "long_pw_user",
                            "email": "longpw@soc.internal",
                            "password": over_128,
                            "full_name": "Long PW User",
                            "role": "SECURITY_ANALYST"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(long_reg_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let suffix = Uuid::new_v4().to_string()[..8].to_string();
        let username = format!("pwd_comp_{}", suffix);
        let email = format!("{}@soc.internal", username);
        let initial_password = "ComplexityInitialPass123!@#";

        let reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": username,
                            "email": email,
                            "password": initial_password,
                            "full_name": "Complexity User",
                            "role": "SECURITY_ANALYST"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);

        let login_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": username,
                            "password": initial_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let login_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let token = login_body["token"].as_str().unwrap().to_string();

        let weak_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": initial_password,
                            "new_password": "Short1!",
                            "confirm_password": "Short1!"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(weak_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let no_special_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": initial_password,
                            "new_password": "NoSpecialCharacters12345",
                            "confirm_password": "NoSpecialCharacters12345"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_special_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let demo_pw_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": initial_password,
                            "new_password": "Admin@SOC2026!",
                            "confirm_password": "Admin@SOC2026!"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(demo_pw_res.status(), StatusCode::BAD_REQUEST);

        let reuse_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": initial_password,
                            "new_password": initial_password,
                            "confirm_password": initial_password
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reuse_res.status(), StatusCode::BAD_REQUEST);
    })
    .await;
}

#[tokio::test]
async fn test_rbac_access_matrix_all_four_roles() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        let roles = [
            ("SOC_MANAGER", "MgrStrongPass123!@#"),
            ("SECURITY_ANALYST", "AnalystStrongPass123!@#"),
            ("VIEWER", "ViewerStrongPass123!@#"),
        ];

        for (role_name, password) in roles {
            let suffix = Uuid::new_v4().to_string()[..8].to_string();
            let username = format!("user_{}_{}", role_name.to_lowercase(), suffix);
            let email = format!("{}@soc.internal", username);

            let reg_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/register")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {}", admin_token))
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "username": username,
                                "email": email,
                                "password": password,
                                "full_name": format!("Test User {}", role_name),
                                "role": role_name
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reg_res.status(), StatusCode::CREATED);

            let login_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "username_or_email": username,
                                "password": password
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login_res.status(), StatusCode::OK);
            let login_body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let token = login_body["token"].as_str().unwrap().to_string();

            let me_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/auth/me")
                        .header("authorization", format!("Bearer {}", token))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(me_res.status(), StatusCode::OK);

            let reg_attempt_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/register")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {}", token))
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "username": format!("hacked_{}", suffix),
                                "email": format!("hacked_{}@soc.internal", suffix),
                                "password": "Password123!@#",
                                "full_name": "Hacked User"
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reg_attempt_res.status(), StatusCode::FORBIDDEN);

            let list_users_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/users")
                        .header("authorization", format!("Bearer {}", token))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if role_name == "SOC_MANAGER" {
                assert_eq!(list_users_res.status(), StatusCode::OK);
            } else {
                assert_eq!(list_users_res.status(), StatusCode::FORBIDDEN);
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_audit_log_append_only_and_protected_action_anti_forgery() {
    with_test_sandbox(|sandbox| async move {
        let pool = sandbox.runtime_pool().await;

        // Normal audit log INSERT as runtime user succeeds
        assert!(sqlx::query(
            "INSERT INTO audit_logs (action, entity_type, details) VALUES ('SECURITY_TEST', 'AUDIT', '{\"test\": true}')"
        )
        .execute(&pool)
        .await
        .is_ok());

        // Forged protected setup/recovery audit actions MUST fail BOTH pre-init and post-init
        for protected_action in [
            "ADMIN_INITIAL_SETUP_COMPLETED",
            "PRIVILEGED_INITIALIZATION_RECOVERY",
            "PRIVILEGED_RECOVERY_QUARANTINE",
        ] {
            let forged = sqlx::query(
                "INSERT INTO audit_logs (action, entity_type, details) VALUES ($1, 'USER', '{}')",
            )
            .bind(protected_action)
            .execute(&pool)
            .await;
            assert!(
                forged.is_err(),
                "soc_app_test must not be able to forge {} pre-init",
                protected_action
            );
        }

        setup_sec_admin(&sandbox).await;

        for protected_action in [
            "ADMIN_INITIAL_SETUP_COMPLETED",
            "PRIVILEGED_INITIALIZATION_RECOVERY",
            "PRIVILEGED_RECOVERY_QUARANTINE",
        ] {
            let forged_post = sqlx::query(
                "INSERT INTO audit_logs (action, entity_type, details) VALUES ($1, 'USER', '{}')",
            )
            .bind(protected_action)
            .execute(&pool)
            .await;
            assert!(
                forged_post.is_err(),
                "soc_app_test must not be able to forge {} post-init",
                protected_action
            );
        }

        assert!(sqlx::query("DELETE FROM audit_logs").execute(&pool).await.is_err());
        assert!(
            sqlx::query("UPDATE audit_logs SET action = 'ALTERED'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(sqlx::query("TRUNCATE TABLE audit_logs").execute(&pool).await.is_err());
        assert!(sqlx::query("CREATE TRIGGER test_trg BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable_trigger()").execute(&pool).await.is_err());
    })
    .await;
}

#[tokio::test]
async fn test_database_effective_privilege_isolation_and_anti_inheritance() {
    with_test_sandbox(|sandbox| async move {
        let pool = sandbox.runtime_pool().await;

        // 1. Runtime role cannot execute DDL
        assert!(
            sqlx::query("CREATE TABLE test_unauthorized_table (id INT)")
                .execute(&pool)
                .await
                .is_err()
        );

        // 2. Runtime role cannot execute setup function
        assert!(
            sqlx::query("SELECT * FROM execute_initial_admin_setup('bad', 'bad@soc.internal', 'Bad', '$argon2id$v=19$m=19456,t=2,p=1$IKb4fzru40SPuUnqRdaNRg$amYkw1EpkLtavpUldPFvwXZZrsv2LT6DDAa9uZ5JB7c')")
                .execute(&pool)
                .await
                .is_err()
        );

        // 3. Setup role cannot execute DML on tables
        assert!(
            sqlx::query("INSERT INTO roles (name) VALUES ('ROGUE_ROLE')")
                .execute(&sandbox.setup_pool)
                .await
                .is_err()
        );

        // 4. Runtime role cannot SET ROLE to migrator or setup role
        assert!(sqlx::query("SET ROLE soc_migrator_test")
            .execute(&pool)
            .await
            .is_err());
        assert!(sqlx::query("SET ROLE soc_setup_test")
            .execute(&pool)
            .await
            .is_err());

        // 5. Inspect live PostgreSQL catalog role attributes, memberships, ownership & table grants
        let role_flags = sqlx::query(
            r#"
            SELECT r.rolsuper, r.rolinherit, r.rolcreatedb, r.rolcreaterole, r.rolbypassrls, r.rolreplication,
                   (SELECT COUNT(*) FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid) AS member_cnt
            FROM pg_catalog.pg_roles r
            WHERE r.rolname = current_user
            "#,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!role_flags.get::<bool, _>("rolsuper"));
        assert!(!role_flags.get::<bool, _>("rolinherit"));
        assert!(!role_flags.get::<bool, _>("rolcreatedb"));
        assert!(!role_flags.get::<bool, _>("rolcreaterole"));
        assert!(!role_flags.get::<bool, _>("rolbypassrls"));
        assert!(!role_flags.get::<bool, _>("rolreplication"));
        assert_eq!(role_flags.get::<i64, _>("member_cnt"), 0);

        let owned_objs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)",
        )
        .bind(&sandbox.schema_name)
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();
        assert_eq!(owned_objs, 0);

        // 6. Verify system_initialization ACLs: explicit non-NULL ACL, zero PUBLIC (OID 0) grants,
        // direct grants limited strictly to test roles' intended subset, and strict effective isolation
        let (sys_init_explicit_acl, sys_init_public_grants): (bool, i64) = sqlx::query_as(
            r#"
            SELECT c.relacl IS NOT NULL,
                   (
                       SELECT COUNT(*)
                       FROM pg_catalog.aclexplode(
                           COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))
                       ) AS a
                       WHERE a.grantee = 0
                   )
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1
              AND c.relname = 'system_initialization'
              AND c.relkind = 'r'
            "#,
        )
        .bind(&sandbox.schema_name)
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();
        assert!(
            sys_init_explicit_acl,
            "system_initialization must have an explicit non-NULL relacl"
        );
        assert_eq!(
            sys_init_public_grants, 0,
            "PUBLIC (grantee OID 0) must hold zero table ACL entries on system_initialization"
        );

        for (role_name, expected_direct) in [
            ("soc_app_test", vec!["SELECT".to_string()]),
            ("soc_setup_test", vec!["SELECT".to_string()]),
            ("soc_app", Vec::new()),
            ("soc_setup", Vec::new()),
        ] {
            let direct_privs: Vec<String> = sqlx::query_scalar(
                r#"
                SELECT a.privilege_type
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_roles r ON r.rolname = $2
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))
                ) AS a
                WHERE n.nspname = $1
                  AND c.relname = 'system_initialization'
                  AND c.relkind = 'r'
                  AND a.grantee = r.oid
                ORDER BY a.privilege_type
                "#,
            )
            .bind(&sandbox.schema_name)
            .bind(role_name)
            .fetch_all(&sandbox.migrator_pool)
            .await
            .unwrap();
            assert_eq!(
                direct_privs, expected_direct,
                "Unexpected direct ACL grants for '{}' on system_initialization",
                role_name
            );
        }

        for priv_name in [
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        ] {
            for role_name in ["soc_app_test", "soc_setup_test", "soc_app", "soc_setup"] {
                let has_eff: bool = sqlx::query_scalar(
                    r#"
                    SELECT pg_catalog.has_table_privilege(r.oid, c.oid, $3)
                    FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_catalog.pg_roles r ON r.rolname = $2
                    WHERE n.nspname = $1
                      AND c.relname = 'system_initialization'
                      AND c.relkind = 'r'
                    "#,
                )
                .bind(&sandbox.schema_name)
                .bind(role_name)
                .bind(priv_name)
                .fetch_one(&sandbox.migrator_pool)
                .await
                .unwrap();

                let should_have_eff = priv_name == "SELECT"
                    && matches!(role_name, "soc_app_test" | "soc_setup_test");
                assert_eq!(
                    has_eff, should_have_eff,
                    "Unexpected effective {} privilege ({}) for '{}' on system_initialization",
                    priv_name, has_eff, role_name
                );
            }
        }

        // 7. Verify setup & trigger function ACLs via schema-qualified regprocedure signatures:
        // explicit non-NULL proacl, zero PUBLIC (OID 0) grants, exact direct grants, and concrete role effective EXECUTE checks
        for trig_fn in [
            "execute_initial_admin_setup(VARCHAR, VARCHAR, VARCHAR, VARCHAR)",
            "system_initialization_immutable_trigger()",
            "audit_logs_protected_action_trigger()",
            "pre_init_protect_users_trigger()",
            "pre_init_protect_assoc_and_history_trigger()",
            "audit_logs_immutable_trigger()",
            "incident_history_immutable_trigger()",
        ] {
            let qualified = format!("\"{}\".{}", sandbox.schema_name, trig_fn);
            let is_setup_fn = trig_fn.starts_with("execute_initial_admin_setup(");

            let (fn_explicit_acl, fn_public_grants): (bool, i64) = sqlx::query_as(
                r#"
                SELECT p.proacl IS NOT NULL,
                       (
                           SELECT COUNT(*)
                           FROM pg_catalog.aclexplode(
                               COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
                           ) AS a
                           WHERE a.grantee = 0
                             AND a.privilege_type = 'EXECUTE'
                       )
                FROM pg_catalog.pg_proc p
                WHERE p.oid = pg_catalog.to_regprocedure($1)
                "#,
            )
            .bind(&qualified)
            .fetch_one(&sandbox.migrator_pool)
            .await
            .unwrap();
            assert!(
                fn_explicit_acl,
                "Function {} must have an explicit non-NULL proacl",
                qualified
            );
            assert_eq!(
                fn_public_grants, 0,
                "PUBLIC (grantee OID 0) must hold zero EXECUTE grants on {}",
                qualified
            );

            for role_name in ["soc_app_test", "soc_setup_test", "soc_app", "soc_setup"] {
                let expect_exec = is_setup_fn && role_name == "soc_setup_test";
                let (direct_exec_cnt, eff_exec): (i64, bool) = sqlx::query_as(
                    r#"
                    SELECT (
                               SELECT COUNT(*)
                               FROM pg_catalog.aclexplode(
                                   COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
                               ) AS a
                               WHERE a.grantee = r.oid
                                 AND a.privilege_type = 'EXECUTE'
                           ),
                           pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE')
                    FROM pg_catalog.pg_proc p
                    JOIN pg_catalog.pg_roles r ON r.rolname = $2
                    WHERE p.oid = pg_catalog.to_regprocedure($1)
                    "#,
                )
                .bind(&qualified)
                .bind(role_name)
                .fetch_one(&sandbox.migrator_pool)
                .await
                .unwrap();

                assert_eq!(
                    direct_exec_cnt,
                    if expect_exec { 1 } else { 0 },
                    "Unexpected direct EXECUTE ACL count for '{}' on {}",
                    role_name,
                    qualified
                );
                assert_eq!(
                    eff_exec, expect_exec,
                    "Unexpected effective EXECUTE privilege for '{}' on {}",
                    role_name,
                    qualified
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_pre_initialization_user_role_and_history_tampering_rejected() {
    with_test_sandbox(|sandbox| async move {
        let pool = sandbox.runtime_pool().await;

        // 1. Direct INSERT/DELETE on users rejected pre-init
        assert!(sqlx::query(
            "INSERT INTO users (username, email, password_hash, full_name) VALUES ('rogue', 'rogue@soc.internal', '$argon2id$v=19$m=19456,t=2,p=1$IKb4fzru40SPuUnqRdaNRg$amYkw1EpkLtavpUldPFvwXZZrsv2LT6DDAa9uZ5JB7c', 'Rogue')"
        )
        .execute(&pool)
        .await
        .is_err());

        // 2. Modifying password_hash / must_change_password / username / is_active rejected pre-init
        assert!(
            sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'admin'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE users SET password_hash = '$argon2id$v=19$m=19456,t=2,p=1$IKb4fzru40SPuUnqRdaNRg$amYkw1EpkLtavpUldPFvwXZZrsv2LT6DDAa9uZ5JB7c' WHERE username = 'admin'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE users SET username = 'hijacked' WHERE username = 'admin'")
                .execute(&pool)
                .await
                .is_err()
        );

        // 3. Allowlisted lockout counter increment succeeds pre-init, decrement rejected
        assert!(
            sqlx::query("UPDATE users SET failed_login_attempts = failed_login_attempts + 1, updated_at = CURRENT_TIMESTAMP WHERE username = 'admin'")
                .execute(&pool)
                .await
                .is_ok()
        );
        assert!(
            sqlx::query("UPDATE users SET failed_login_attempts = 0 WHERE username = 'admin'")
                .execute(&pool)
                .await
                .is_err()
        );

        // 4. user_roles & user_password_history writes rejected pre-init
        let admin_id: Uuid =
            sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(sqlx::query(
            "INSERT INTO user_password_history (user_id, password_hash) VALUES ($1, '$argon2id$v=19$m=19456,t=2,p=1$fake$fake')"
        )
        .bind(admin_id)
        .execute(&pool)
        .await
        .is_err());

        assert!(sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await
            .is_err());

        // 5. Temp-table search_path shadowing cannot bypass triggers on the exact poisoned connection
        let mut poisoned_conn = pool.acquire().await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE pg_temp.system_initialization (id BOOLEAN, is_initialized BOOLEAN)",
        )
        .execute(&mut *poisoned_conn)
        .await
        .unwrap();
        sqlx::query("INSERT INTO pg_temp.system_initialization VALUES (true, true)")
            .execute(&mut *poisoned_conn)
            .await
            .unwrap();

        // Force hostile session search_path with pg_temp first on this exact connection
        let hostile_search_path = format!("pg_temp, {}, extensions", sandbox.schema_name);
        sqlx::query("SELECT pg_catalog.set_config('search_path', $1, false)")
            .bind(&hostile_search_path)
            .execute(&mut *poisoned_conn)
            .await
            .unwrap();

        // Execute UPDATE against the actual schema-qualified users table on the exact same connection
        let poisoned_users_sql = format!(
            "UPDATE \"{}\".users SET must_change_password = false WHERE LOWER(username) = 'admin'",
            sandbox.schema_name
        );
        let user_tamper_res = sqlx::query(&poisoned_users_sql)
            .execute(&mut *poisoned_conn)
            .await;
        let user_tamper_err = user_tamper_res
            .expect_err("Pre-init users trigger must reject update even on TEMP-poisoned connection");
        let user_db_err = user_tamper_err
            .as_database_error()
            .expect("Rejection must be a PostgreSQL trigger error");
        assert!(
            user_db_err
                .message()
                .contains("Pre-initialization UPDATE on users is restricted strictly to lockout tracking columns."),
            "Unexpected error (must come from pre_init_protect_users_trigger, not missing relation): {}",
            user_db_err.message()
        );

        // Execute INSERT against the actual schema-qualified user_password_history on the exact same connection
        let poisoned_history_sql = format!(
            "INSERT INTO \"{}\".user_password_history (user_id, password_hash) VALUES ($1, '$argon2id$v=19$m=19456,t=2,p=1$fake$fake')",
            sandbox.schema_name
        );
        let history_tamper_err = sqlx::query(&poisoned_history_sql)
            .bind(admin_id)
            .execute(&mut *poisoned_conn)
            .await
            .expect_err("Pre-init history trigger must reject insert even on TEMP-poisoned connection");
        let history_db_err = history_tamper_err
            .as_database_error()
            .expect("Rejection must be a PostgreSQL trigger error");
        assert!(
            history_db_err
                .message()
                .contains("Non-owner INSERT on user_password_history is prohibited prior to initial administrator setup."),
            "Unexpected error (must come from pre_init_protect_assoc_and_history_trigger): {}",
            history_db_err.message()
        );

        // Clean session temp table and restore search_path before returning connection to pool
        sqlx::query("DROP TABLE IF EXISTS pg_temp.system_initialization")
            .execute(&mut *poisoned_conn)
            .await
            .unwrap();
        sqlx::query("SELECT pg_catalog.set_config('search_path', $1, false)")
            .bind(&sandbox.search_path)
            .execute(&mut *poisoned_conn)
            .await
            .unwrap();
        drop(poisoned_conn);

        assert!(UserRepository::is_setup_required(&sandbox.setup_pool)
            .await
            .unwrap());
    })
    .await;
}

/// Builds a deterministic 1-connection pool whose sole connection holds a poisoned
/// `pg_temp.system_initialization` table and puts `pg_temp` first in `search_path`.
async fn create_poisoned_single_conn_setup_pool(
    schema_name: &str,
    spoof_initialized: bool,
) -> sqlx::PgPool {
    let env_cfg = load_isolated_test_env();
    let hostile_search_path = format!("pg_temp, {}, extensions", schema_name);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .min_connections(1)
        .connect(&env_cfg.setup_database_url)
        .await
        .expect("Dedicated single-connection setup pool must connect");

    {
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE pg_temp.system_initialization (id BOOLEAN, is_initialized BOOLEAN, initialization_provenance VARCHAR(32), initialized_at TIMESTAMPTZ, initialized_by_user_id UUID)",
        )
        .execute(&mut *conn)
        .await
        .unwrap();

        if spoof_initialized {
            sqlx::query(
                "INSERT INTO pg_temp.system_initialization VALUES (TRUE, TRUE, 'LIVE_SETUP', NOW(), NULL)",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
        } else {
            sqlx::query(
                "INSERT INTO pg_temp.system_initialization VALUES (TRUE, FALSE, 'UNINITIALIZED', NULL, NULL)",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
        }

        sqlx::query("SELECT pg_catalog.set_config('search_path', $1, false)")
            .bind(&hostile_search_path)
            .execute(&mut *conn)
            .await
            .unwrap();

        let shadowed_oid: i64 = sqlx::query_scalar(
            "SELECT pg_catalog.to_regclass('system_initialization')::oid::bigint",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        let temp_oid: i64 = sqlx::query_scalar(
            "SELECT pg_catalog.to_regclass('pg_temp.system_initialization')::oid::bigint",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(
            shadowed_oid, temp_oid,
            "Hostile session search_path must shadow unqualified system_initialization before setup call"
        );
    }

    pool
}

#[tokio::test]
async fn test_first_admin_setup_concurrency_rollback_and_replay_immunity() {
    // Part A: Deterministic single-connection poisoned TEMP table pre-initialization test
    with_test_sandbox(|sandbox| async move {
        let poisoned_single_pool =
            create_poisoned_single_conn_setup_pool(&sandbox.schema_name, true).await;

        let setup_res = UserRepository::setup_initial_admin(
            &poisoned_single_pool,
            &SetupAdminInput {
                username: "poison_immune_admin".to_string(),
                email: "poison_immune@soc.internal".to_string(),
                password: "PoisonImmunePass123!@#".to_string(),
                confirm_password: "PoisonImmunePass123!@#".to_string(),
                full_name: "Poison Immune Admin".to_string(),
            },
        )
        .await;
        poisoned_single_pool.close().await;

        let (created_user, _) = setup_res
            .expect("execute_initial_admin_setup must ignore pg_temp.system_initialization");
        assert_eq!(created_user.username, "poison_immune_admin");
        assert!(!UserRepository::is_setup_required(&sandbox.setup_pool)
            .await
            .unwrap());
    })
    .await;

    // Part B: Rollback, concurrency exclusion, post-init poisoned replay rejection, and irreversibility
    with_test_sandbox(|sandbox| async move {
        // 1. Invalid hash input to setup rolls back completely (system_initialization remains FALSE)
        let bad_hash_call = sqlx::query(
            "SELECT * FROM execute_initial_admin_setup('bad_admin', 'bad_admin@soc.internal', 'Bad Admin', 'plaintext_not_argon2id')",
        )
        .execute(&sandbox.setup_pool)
        .await;
        assert!(bad_hash_call.is_err());
        assert!(UserRepository::is_setup_required(&sandbox.setup_pool).await.unwrap());

        // 2. Concurrent setup calls: exactly 1 succeeds, concurrent caller fails, 1 audit event
        let pool1 = sandbox.setup_pool.clone();
        let pool2 = sandbox.setup_pool.clone();

        let h1 = tokio::spawn(async move {
            UserRepository::setup_initial_admin(
                &pool1,
                &SetupAdminInput {
                    username: "race_admin_1".to_string(),
                    email: "race1@soc.internal".to_string(),
                    password: "RacePass123456!@#".to_string(),
                    confirm_password: "RacePass123456!@#".to_string(),
                    full_name: "Race Administrator 1".to_string(),
                },
            )
            .await
        });

        let h2 = tokio::spawn(async move {
            UserRepository::setup_initial_admin(
                &pool2,
                &SetupAdminInput {
                    username: "race_admin_2".to_string(),
                    email: "race2@soc.internal".to_string(),
                    password: "RacePass654321!@#".to_string(),
                    confirm_password: "RacePass654321!@#".to_string(),
                    full_name: "Race Administrator 2".to_string(),
                },
            )
            .await
        });

        let (r1, r2) = tokio::join!(h1, h2);
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
        assert_eq!(ok_count, 1, "Exactly one concurrent setup call must succeed");

        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'ADMIN_INITIAL_SETUP_COMPLETED'",
        )
        .fetch_one(&sandbox.runtime_pool().await)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);

        // 3. Deterministic single-connection poisoned TEMP table replay attempt after initialization
        let poisoned_replay_pool =
            create_poisoned_single_conn_setup_pool(&sandbox.schema_name, false).await;

        let poisoned_replay_res = UserRepository::setup_initial_admin(
            &poisoned_replay_pool,
            &SetupAdminInput {
                username: "poison_replay_attacker".to_string(),
                email: "poison_replay@soc.internal".to_string(),
                password: "PoisonReplayPass123!@#".to_string(),
                confirm_password: "PoisonReplayPass123!@#".to_string(),
                full_name: "Poison Replay Attacker".to_string(),
            },
        )
        .await;
        poisoned_replay_pool.close().await;

        match poisoned_replay_res {
            Err(AppError::Forbidden(msg)) => {
                assert!(
                    msg.contains("INITIALIZATION_ALREADY_COMPLETED"),
                    "Expected SOC01 INITIALIZATION_ALREADY_COMPLETED rejection, got: {}",
                    msg
                );
            }
            other => panic!(
                "Poisoned TEMP-table replay must fail with Forbidden(INITIALIZATION_ALREADY_COMPLETED), got: {:?}",
                other
            ),
        }

        // 4. Verify replay immunity even if sole ADMIN is deactivated OR forced into must_change_password=true
        let admin_id: Uuid = sqlx::query_scalar(
            "SELECT u.id FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id WHERE r.name = 'ADMIN' LIMIT 1",
        )
        .fetch_one(&sandbox.runtime_pool().await)
        .await
        .unwrap();

        sqlx::query("UPDATE users SET is_active = false, must_change_password = true WHERE id = $1")
            .bind(admin_id)
            .execute(&sandbox.runtime_pool().await)
            .await
            .unwrap();

        assert!(!UserRepository::is_setup_required(&sandbox.setup_pool).await.unwrap());
        let replay = UserRepository::setup_initial_admin(
            &sandbox.setup_pool,
            &SetupAdminInput {
                username: "replay_attacker".to_string(),
                email: "replay@soc.internal".to_string(),
                password: "ReplayPass123456!@#".to_string(),
                confirm_password: "ReplayPass123456!@#".to_string(),
                full_name: "Replay Attacker".to_string(),
            },
        )
        .await;
        assert!(replay.is_err());

        // 5. Irreversibility trigger blocks even soc_migrator_test from resetting or deleting system_initialization
        assert!(
            sqlx::query("UPDATE system_initialization SET is_initialized = FALSE")
                .execute(&sandbox.migrator_pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM system_initialization")
                .execute(&sandbox.migrator_pool)
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn test_must_change_password_enforcement_across_all_four_roles() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;
        let pool = sandbox.runtime_pool().await;

        for role_name in ["ADMIN", "SOC_MANAGER", "SECURITY_ANALYST", "VIEWER"] {
            let suffix = Uuid::new_v4().to_string()[..8].to_string();
            let username = format!("mcp_{}_{}", role_name.to_lowercase(), suffix);
            let password = "MustChangePass123!@#";
            let hash = hash_password(password).unwrap();

            let (user, _) = UserRepository::create_user(
                &pool,
                &RegisterRequest {
                    username: username.clone(),
                    email: format!("{}@soc.internal", username),
                    password: password.to_string(),
                    full_name: format!("MCP {} User", role_name),
                    role: Some(role_name.to_string()),
                },
                &hash,
                role_name,
            )
            .await
            .unwrap();

            sqlx::query("UPDATE users SET must_change_password = true WHERE id = $1")
                .bind(user.id)
                .execute(&pool)
                .await
                .unwrap();

            let login_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "username_or_email": username,
                                "password": password
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login_res.status(), StatusCode::OK);
            let login_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(login_res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(login_json["must_change_password"], true);
            let token = login_json["token"].as_str().unwrap().to_string();

            // Allowlisted: GET /auth/me must succeed
            let me_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/auth/me")
                        .header("authorization", format!("Bearer {}", token))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(me_res.status(), StatusCode::OK);

            // Blocked protected endpoints for ALL roles including ADMIN -> 403 PASSWORD_CHANGE_REQUIRED
            for (method, uri, body_opt) in [
                ("GET", "/api/v1/alerts", None),
                ("GET", "/api/v1/incidents", None),
                ("GET", "/api/v1/users", None),
                (
                    "POST",
                    "/api/v1/auth/register",
                    Some(json!({
                        "username": format!("bypass_{}", suffix),
                        "email": format!("bypass_{}@soc.internal", suffix),
                        "password": "BypassPassword123!@#",
                        "full_name": "Bypass Attempt"
                    })),
                ),
            ] {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {}", token));
                let body = if let Some(b) = body_opt {
                    builder = builder.header("content-type", "application/json");
                    Body::from(serde_json::to_vec(&b).unwrap())
                } else {
                    Body::empty()
                };
                let blocked_res = sandbox
                    .app
                    .clone()
                    .oneshot(builder.body(body).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    blocked_res.status(),
                    StatusCode::FORBIDDEN,
                    "Role {} with must_change_password=true must be blocked on {} {}",
                    role_name,
                    method,
                    uri
                );
                let err_json: serde_json::Value = serde_json::from_slice(
                    &axum::body::to_bytes(blocked_res.into_body(), usize::MAX)
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(err_json["error"]["code"], "PASSWORD_CHANGE_REQUIRED");
            }

            // Allowlisted: POST /auth/change-password succeeds, revokes token, and unlocks access after re-login
            let rotated_password = "RotatedStrongPass2026!@#";
            let rot_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/change-password")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {}", token))
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "current_password": password,
                                "new_password": rotated_password,
                                "confirm_password": rotated_password
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rot_res.status(), StatusCode::OK);

            // Re-login and confirm protected route now works according to role
            let relogin_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "username_or_email": username,
                                "password": rotated_password
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let relogin_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(relogin_res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(relogin_json["must_change_password"], false);
            let fresh_token = relogin_json["token"].as_str().unwrap();

            let alerts_res = sandbox
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/v1/alerts")
                        .header("authorization", format!("Bearer {}", fresh_token))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(alerts_res.status(), StatusCode::OK);
        }

        // Verify primary admin token remains valid after creating & rotating role test accounts
        let admin_users = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/users")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_users.status(), StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn test_logout_and_rotation_fail_visibly_when_database_unavailable() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_admin_token(&sandbox).await;

        // Shut down DB pool cleanly to simulate DB outage
        sandbox.db_manager.shutdown().await;

        // Logout MUST NOT return 200 OK when DB is offline
        let logout_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/logout")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::INTERNAL_SERVER_ERROR);

        // Password change MUST NOT return 200 OK when DB is offline
        let change_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/change-password")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "current_password": "SecAdminPass2026!@#",
                            "new_password": "OfflineRotateAttempt123!@#",
                            "confirm_password": "OfflineRotateAttempt123!@#"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(change_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    })
    .await;
}

#[tokio::test]
async fn test_orphan_cleanup_skips_active_schema_and_revoked_token_cleanup() {
    with_test_sandbox(|sandbox| async move {
        let pool = sandbox.runtime_pool().await;

        // 1. Validate orphan sweeper safely skips active schema held by keepalive advisory lock
        let dropped = cleanup_orphan_test_schemas(0)
            .await
            .expect("Orphan cleanup check should succeed safely");
        assert!(
            !dropped.contains(&sandbox.schema_name),
            "Orphan sweeper must skip actively locked test schema"
        );
        assert!(validate_ephemeral_schema_ident("public").is_err());

        // 2. Test expired revoked token cleanup
        let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

        let expired_jti = Uuid::new_v4().to_string();
        let valid_jti = Uuid::new_v4().to_string();

        sqlx::query(
            "INSERT INTO revoked_tokens (user_id, jti, reason, revoked_at, expires_at) VALUES ($1, $2, 'TEST_EXPIRED', NOW() - INTERVAL '3 hours', NOW() - INTERVAL '2 hours')",
        )
        .bind(user_id)
        .bind(&expired_jti)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO revoked_tokens (user_id, jti, reason, revoked_at, expires_at) VALUES ($1, $2, 'TEST_ACTIVE', NOW(), NOW() + INTERVAL '24 hours')",
        )
        .bind(user_id)
        .bind(&valid_jti)
        .execute(&pool)
        .await
        .unwrap();

        let purged = UserRepository::cleanup_expired_revoked_tokens(&pool)
            .await
            .unwrap();
        assert!(purged >= 1);
        assert!(!UserRepository::is_token_revoked(&pool, &expired_jti).await.unwrap());
        assert!(UserRepository::is_token_revoked(&pool, &valid_jti).await.unwrap());
        assert!(Utc::now().timestamp() > 0);
    })
    .await;
}
