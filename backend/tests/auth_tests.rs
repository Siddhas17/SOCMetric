mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::{with_test_sandbox, TestSandbox};
use serde_json::json;
use tower::ServiceExt;

async fn setup_test_admin(sandbox: &TestSandbox) -> (&'static str, &'static str) {
    let username = "auth_test_admin";
    let password = "AuthTestAdmin2026!@#";
    sandbox
        .complete_setup_as_setup_role(
            username,
            "auth_test_admin@soc.internal",
            "Auth Test Admin",
            password,
        )
        .await;
    (username, password)
}

async fn get_test_admin_token(sandbox: &TestSandbox) -> String {
    let (admin_user, admin_pass) = setup_test_admin(sandbox).await;

    let payload = json!({
        "username_or_email": admin_user,
        "password": admin_pass
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let res = sandbox.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    body["token"]
        .as_str()
        .expect("Token must exist")
        .to_string()
}

#[tokio::test]
async fn test_demonstration_password_strictly_rejected_for_bootstrap_admin() {
    with_test_sandbox(|sandbox| async move {
        let payload = json!({
            "username_or_email": "admin",
            "password": "Admin@SOC2026!"
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let res = sandbox.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error"]["code"], "UNAUTHORIZED");
    })
    .await;
}

#[tokio::test]
async fn test_public_browser_setup_endpoint_is_retired() {
    with_test_sandbox(|sandbox| async move {
        // Read-only setup-status remains active and reports pending CLI setup
        let status_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/setup-status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_res.status(), StatusCode::OK);
        let status_bytes = axum::body::to_bytes(status_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let status_json: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
        assert_eq!(status_json["setup_required"], true);

        // Unauthenticated POST /api/v1/auth/setup-admin is completely retired
        let retired_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/setup-admin")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": "rogue_web_admin",
                            "email": "rogue@soc.internal",
                            "password": "StrongPassword123!@#",
                            "confirm_password": "StrongPassword123!@#",
                            "full_name": "Rogue Web Admin"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retired_res.status(), StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn test_admin_successful_login() {
    with_test_sandbox(|sandbox| async move {
        let (admin_user, admin_pass) = setup_test_admin(&sandbox).await;

        let payload = json!({
            "username_or_email": admin_user,
            "password": admin_pass
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let res = sandbox.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        assert!(body["token"].is_string());
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["user"]["username"], admin_user);
        assert_eq!(body["user"]["roles"][0], "ADMIN");
    })
    .await;
}

#[tokio::test]
async fn test_login_incorrect_password() {
    with_test_sandbox(|sandbox| async move {
        let (admin_user, _) = setup_test_admin(&sandbox).await;

        let payload = json!({
            "username_or_email": admin_user,
            "password": "WrongPassword123!@#"
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let res = sandbox.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error"]["code"], "UNAUTHORIZED");
        assert_eq!(body["error"]["message"], "Invalid username or password");
    })
    .await;
}

#[tokio::test]
async fn test_login_unknown_user() {
    with_test_sandbox(|sandbox| async move {
        setup_test_admin(&sandbox).await;

        let payload = json!({
            "username_or_email": "nonexistent_operator_999",
            "password": "SomeRandomPassword123!"
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let res = sandbox.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["error"]["message"], "Invalid username or password");
    })
    .await;
}

#[tokio::test]
async fn test_rbac_user_registration_and_permission_enforcement() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_test_admin_token(&sandbox).await;

        let unique_suffix = uuid::Uuid::new_v4().to_string()[..8].to_string();
        let manager_username = format!("mgr_{}", unique_suffix);
        let manager_email = format!("{}@soc.internal", manager_username);
        let manager_pass = "ManagerSecurePass123!@#";

        let reg_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/register")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", admin_token))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "username": manager_username,
                    "email": manager_email,
                    "password": manager_pass,
                    "full_name": "Test SOC Manager",
                    "role": "SOC_MANAGER"
                }))
                .unwrap(),
            ))
            .unwrap();

        let reg_res = sandbox.app.clone().oneshot(reg_req).await.unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);

        let viewer_username = format!("view_{}", unique_suffix);
        let viewer_email = format!("{}@soc.internal", viewer_username);
        let viewer_pass = "ViewerSecurePass123!@#";

        let reg_viewer_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/register")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", admin_token))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "username": viewer_username,
                    "email": viewer_email,
                    "password": viewer_pass,
                    "full_name": "Test Viewer",
                    "role": "VIEWER"
                }))
                .unwrap(),
            ))
            .unwrap();

        let reg_viewer_res = sandbox.app.clone().oneshot(reg_viewer_req).await.unwrap();
        assert_eq!(reg_viewer_res.status(), StatusCode::CREATED);

        let viewer_login_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "username_or_email": viewer_username,
                    "password": viewer_pass
                }))
                .unwrap(),
            ))
            .unwrap();

        let viewer_login_res = sandbox.app.clone().oneshot(viewer_login_req).await.unwrap();
        assert_eq!(viewer_login_res.status(), StatusCode::OK);
        let viewer_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(viewer_login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let viewer_token = viewer_body["token"].as_str().unwrap();

        let list_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/users")
                    .header("authorization", format!("Bearer {}", viewer_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::FORBIDDEN);

        let unauth_reg_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/register")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", viewer_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username": "unauthorized_user",
                            "email": "unauth@soc.internal",
                            "password": "SomePassword123!@#",
                            "full_name": "Unauthorized Attempt"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_reg_res.status(), StatusCode::FORBIDDEN);

        let mgr_login_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": manager_username,
                            "password": manager_pass
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mgr_login_res.status(), StatusCode::OK);
        let mgr_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(mgr_login_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let mgr_token = mgr_body["token"].as_str().unwrap();

        let mgr_list_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/users")
                    .header("authorization", format!("Bearer {}", mgr_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mgr_list_res.status(), StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn test_privilege_escalation_and_self_modification_prevention() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_test_admin_token(&sandbox).await;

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
        let admin_user: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(me_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_id = admin_user["id"].as_str().unwrap();

        let self_deact_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/users/{}/status", admin_id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "is_active": false })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_deact_res.status(), StatusCode::BAD_REQUEST);

        let self_demote_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/v1/users/{}/roles", admin_id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "roles": ["VIEWER"] })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_demote_res.status(), StatusCode::BAD_REQUEST);
    })
    .await;
}

#[tokio::test]
async fn test_inactive_user_cannot_login() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_test_admin_token(&sandbox).await;

        let suffix = uuid::Uuid::new_v4().to_string()[..8].to_string();
        let analyst_username = format!("analyst_{}", suffix);
        let analyst_email = format!("{}@soc.internal", analyst_username);
        let analyst_pass = "AnalystSecurePass123!@#";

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
                            "username": analyst_username,
                            "email": analyst_email,
                            "password": analyst_pass,
                            "full_name": "Test Analyst",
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
        let analyst_id = reg_body["id"].as_str().unwrap();

        let deact_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/users/{}/status", analyst_id))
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
                            "username_or_email": analyst_username,
                            "password": analyst_pass
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::UNAUTHORIZED);

        let reactivate_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/users/{}/status", analyst_id))
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", admin_token))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "is_active": true })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reactivate_res.status(), StatusCode::OK);

        let login_ok_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "username_or_email": analyst_username,
                            "password": analyst_pass
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_ok_res.status(), StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn test_auth_me_and_logout_endpoints() {
    with_test_sandbox(|sandbox| async move {
        let admin_token = get_test_admin_token(&sandbox).await;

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
        let me_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(me_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(me_body["username"], "auth_test_admin");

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

        let no_token_res = sandbox
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/auth/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_token_res.status(), StatusCode::UNAUTHORIZED);
    })
    .await;
}
