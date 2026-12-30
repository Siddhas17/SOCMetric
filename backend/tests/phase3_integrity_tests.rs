mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::{with_test_sandbox, TestSandbox};
use serde_json::{json, Value};
use soc_backend::{
    models::{CreateAlertRequest, RegisterRequest},
    repositories::{AlertRepository, IncidentRepository, UserRepository},
    utils::crypto::hash_password,
};
use tower::ServiceExt;
use uuid::Uuid;

async fn get_token_and_user_for_role(sandbox: &TestSandbox, role: &str) -> (String, Uuid) {
    sandbox.ensure_initialized().await;
    let pool = sandbox.runtime_pool().await;
    let app = &sandbox.app;
    let unique_id = &Uuid::new_v4().to_string()[..8];
    let username = format!("p31_{}_{}", role.to_lowercase(), unique_id);
    let password = "Phase31SecurePass2026!@#";

    let hash = hash_password(password).unwrap();
    let user_req = RegisterRequest {
        username: username.clone(),
        email: format!("{}@soc.internal", username),
        password: password.to_string(),
        full_name: format!("Phase 3.1 {} User", role),
        role: Some(role.to_string()),
    };

    let (user, _) = UserRepository::create_user(&pool, &user_req, &hash, role)
        .await
        .expect("User must be created");

    sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();

    let login_payload = json!({
        "username_or_email": username,
        "password": password
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&login_payload).unwrap()))
        .unwrap();

    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let token = body["token"].as_str().unwrap().to_string();

    (token, user.id)
}

#[tokio::test]
async fn test_transaction_atomicity_and_rollback() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let pool = state.db.get_pool().await.unwrap();

        let non_existent_alert = Uuid::new_v4();
        let unique_marker = format!("RollbackTest-{}", &Uuid::new_v4().to_string()[..8]);

        // Attempt to create an incident with a non-existent alert ID
        let incident_payload = json!({
            "title": unique_marker,
            "description": "This operation must fail and completely rollback",
            "severity": "HIGH",
            "priority": "P2",
            "alert_ids": [non_existent_alert]
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&incident_payload).unwrap()))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Verify incident was NOT committed to the database
        let inc_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM incidents WHERE title = $1)",
        )
        .bind(&unique_marker)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!inc_exists, "Incident must have been rolled back cleanly");

        // Verify no timeline entries exist with this title notes
        let timeline_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM incident_timeline WHERE notes ILIKE $1)",
        )
        .bind(format!("%{}%", unique_marker))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !timeline_exists,
            "Timeline entries must have been rolled back cleanly"
        );

        // Verify no audit log was created for this aborted transaction
        let audit_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM audit_logs WHERE details->>'title' = $1)",
        )
        .bind(&unique_marker)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !audit_exists,
            "Audit logs must have been rolled back cleanly"
        );
    })
    .await;
}

#[tokio::test]
async fn test_analyst_ownership_conflicts_and_isolation() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_a_token, analyst_a_id) =
            get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let (analyst_b_token, _analyst_b_id) =
            get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let (manager_token, manager_id) =
            get_token_and_user_for_role(&sandbox, "SOC_MANAGER").await;

        // 1. Analyst A creates an Alert and self-assigns it
        let alert_payload = json!({
            "title": "Analyst A Assigned Alert",
            "source": "CrowdStrike Falcon",
            "severity": "HIGH",
            "assigned_analyst_id": analyst_a_id
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_a_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&alert_payload).unwrap()))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let alert_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert_id = alert_body["id"].as_str().unwrap().to_string();

        // 2. Analyst B attempts to update Alert A's status -> 403 Forbidden
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/status", alert_id))
            .header("authorization", format!("Bearer {}", analyst_b_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "status": "IN_PROGRESS",
                    "reason": "Analyst B hijacking attempt"
                }))
                .unwrap(),
            ))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Analyst B must not modify Analyst A's assigned alert"
        );

        // 3. Analyst B attempts to reassign Alert A to themselves -> 403 Forbidden
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("authorization", format!("Bearer {}", analyst_b_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": _analyst_b_id })).unwrap(),
            ))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Analyst B must not reassign Analyst A's assigned alert"
        );

        // 4. Analyst A creates an Incident and self-assigns it
        let inc_payload = json!({
            "title": "Analyst A Assigned Incident",
            "description": "Investigation owned by Analyst A",
            "severity": "CRITICAL",
            "priority": "P1",
            "assigned_analyst_id": analyst_a_id
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_a_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc_id = inc_body["id"].as_str().unwrap().to_string();

        // 5. Analyst B attempts to update Incident A's status -> 403 Forbidden
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst_b_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(
                    &json!({ "status": "INVESTIGATING", "notes": "Interfering notes" }),
                )
                .unwrap(),
            ))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Analyst B must not update Analyst A's incident status"
        );

        // 6. Analyst B attempts to resolve Incident A -> 403 Forbidden
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/resolve", inc_id))
            .header("authorization", format!("Bearer {}", analyst_b_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "resolution_summary": "Attempted resolution by unauthorized analyst",
                    "root_cause": "Malware"
                }))
                .unwrap(),
            ))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Analyst B must not resolve Analyst A's incident"
        );

        // 7. SOC_MANAGER can reassign and manage any record
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/assign", inc_id))
            .header("authorization", format!("Bearer {}", manager_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": manager_id })).unwrap(),
            ))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "SOC_MANAGER can reassign any incident"
        );
    })
    .await;
}

#[tokio::test]
async fn test_direct_patch_status_validation_and_closure_protection() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, analyst_id) =
            get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let (manager_token, _) = get_token_and_user_for_role(&sandbox, "SOC_MANAGER").await;

        // Create incident in OPEN status
        let inc_payload = json!({
            "title": "Resolution Bypass Verification Incident",
            "description": "Testing that PATCH status cannot bypass resolution rules",
            "severity": "HIGH",
            "priority": "P2",
            "assigned_analyst_id": analyst_id
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc_id = inc_body["id"].as_str().unwrap().to_string();

        // Transition OPEN -> INVESTIGATING
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "INVESTIGATING", "notes": "Active triage" }))
                    .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Transition INVESTIGATING -> RESOLVED with empty notes/summary -> MUST FAIL (400)
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "RESOLVED", "notes": "   " })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "Transitioning to RESOLVED without summary must fail"
        );

        // Transition INVESTIGATING -> RESOLVED with valid summary -> MUST SUCCEED (200)
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "status": "RESOLVED",
                    "notes": "Remediation verified: Host isolated and cleaned"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Attempt transition to CLOSED by Analyst -> MUST FAIL (403 Forbidden)
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "status": "CLOSED",
                    "notes": "Analyst attempting unauthorized closure"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Only managers and admins can close incidents"
        );

        // Manager closes with empty notes -> MUST FAIL (400)
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/close", inc_id))
            .header("authorization", format!("Bearer {}", manager_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "notes": "" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "Closure notes are mandatory"
        );

        // Manager closes with valid notes -> MUST SUCCEED (200)
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/close", inc_id))
            .header("authorization", format!("Bearer {}", manager_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(
                    &json!({ "notes": "Approved by SOC Manager for formal closure" }),
                )
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Attempt to reopen CLOSED incident -> MUST FAIL (409 Conflict - CLOSED is terminal)
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", manager_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "OPEN", "notes": "Attempting reopen" }))
                    .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::CONFLICT,
            "Closed incidents cannot be reopened"
        );
    })
    .await;
}

#[tokio::test]
async fn test_relationship_consistency_and_sync() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let pool = state.db.get_pool().await.unwrap();

        // 1. Create two alerts
        let alert1_payload = json!({
            "title": "Alert for Relationship Sync 1",
            "source": "EDR Sensor",
            "severity": "HIGH"
        });
        let alert2_payload = json!({
            "title": "Alert for Relationship Sync 2",
            "source": "Network Firewall",
            "severity": "MEDIUM"
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&alert1_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let b1: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert1_id = Uuid::parse_str(b1["id"].as_str().unwrap()).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&alert2_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let b2: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert2_id = Uuid::parse_str(b2["id"].as_str().unwrap()).unwrap();

        // 2. Create Incident linking Alert 1
        let inc_payload = json!({
            "title": "Incident with Alert 1 Linked",
            "severity": "HIGH",
            "priority": "P2",
            "alert_ids": [alert1_id]
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let incident_id = Uuid::parse_str(inc_b["id"].as_str().unwrap()).unwrap();

        // Verify incident_alerts authoritative junction record exists
        let assoc1_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2)",
        )
        .bind(incident_id)
        .bind(alert1_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            assoc1_exists,
            "incident_alerts must contain the relationship"
        );

        // Verify alerts.related_incident_id is NOT mutated (deprecated)
        let deprecated_rel_id = sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT related_incident_id FROM alerts WHERE id = $1",
        )
        .bind(alert1_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            deprecated_rel_id, None,
            "related_incident_id is deprecated and not mutated"
        );

        // Verify alert response from API contains associated_incident_ids
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", alert1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let a1_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc_ids: Vec<String> = a1_body["associated_incident_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(inc_ids.contains(&incident_id.to_string()));

        // 3. Associate Alert 2 via API
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [alert2_id] })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let assoc2_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2)",
        )
        .bind(incident_id)
        .bind(alert2_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            assoc2_exists,
            "incident_alerts must contain the association for alert 2"
        );

        // 4. Duplicate association idempotency check
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [alert2_id] })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "Duplicate association must be idempotent"
        );

        // 5. Associating non-existent alert ID -> 404
        let fake_alert = Uuid::new_v4();
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [fake_alert] })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // 6. Dissociate Alert 1 -> check alert remains in alerts table with related_incident_id = NULL
        let req = Request::builder()
            .method("DELETE")
            .uri(format!(
                "/api/v1/incidents/{}/alerts/{}",
                incident_id, alert1_id
            ))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Verify junction record is deleted
        let assoc_exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2)",
        )
        .bind(incident_id)
        .bind(alert1_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!assoc_exists);

        // Verify underlying alert was NOT deleted and related_incident_id is NULL
        let alert1_after = sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT related_incident_id FROM alerts WHERE id = $1",
        )
        .bind(alert1_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert!(
            alert1_after.is_some(),
            "Underlying alert must NEVER be deleted when unlinked"
        );
        assert_eq!(alert1_after.unwrap(), None);
    })
    .await;
}

#[tokio::test]
async fn test_historical_record_immutability_triggers() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
    let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
    let pool = state.db.get_pool().await.unwrap();

    // 1. Create an incident with note and timeline
    let inc_payload = json!({
        "title": "Immutability Protection Incident",
        "description": "Verifying database trigger protection on notes and timeline",
        "severity": "MEDIUM",
        "priority": "P3"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/incidents")
        .header("authorization", format!("Bearer {}", analyst_token))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
        .unwrap();

    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let inc_b: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let inc_id = Uuid::parse_str(inc_b["id"].as_str().unwrap()).unwrap();

    // Add note
    let note_payload = json!({
        "content": "Initial investigative note that cannot be altered or deleted",
        "note_type": "INVESTIGATION"
    });
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/incidents/{}/notes", inc_id))
        .header("authorization", format!("Bearer {}", analyst_token))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&note_payload).unwrap()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let note_b: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let note_id = Uuid::parse_str(note_b["id"].as_str().unwrap()).unwrap();

    // 2. Direct database UPDATE on incident_notes MUST fail (immutability trigger or grant denial)
    let note_update_result =
        sqlx::query("UPDATE incident_notes SET content = 'Malicious alteration' WHERE id = $1")
            .bind(note_id)
            .execute(&pool)
            .await;
    assert!(
        note_update_result.is_err(),
        "Direct UPDATE on incident_notes must be rejected by database triggers/permissions"
    );

    // 3. Direct database DELETE on incident_notes MUST fail
    let note_delete_result = sqlx::query("DELETE FROM incident_notes WHERE id = $1")
        .bind(note_id)
        .execute(&pool)
        .await;
    assert!(
        note_delete_result.is_err(),
        "Direct DELETE on incident_notes must be rejected by database triggers/permissions"
    );

    // 4. Direct database UPDATE on incident_timeline MUST fail
    let timeline_update_result = sqlx::query(
        "UPDATE incident_timeline SET notes = 'Malicious history alteration' WHERE incident_id = $1",
    )
    .bind(inc_id)
    .execute(&pool)
    .await;
    assert!(
        timeline_update_result.is_err(),
        "Direct UPDATE on incident_timeline must be rejected by database triggers/permissions"
    );

    // 5. Direct database DELETE on incident_timeline MUST fail
    let timeline_delete_result =
        sqlx::query("DELETE FROM incident_timeline WHERE incident_id = $1")
            .bind(inc_id)
            .execute(&pool)
            .await;
    assert!(
        timeline_delete_result.is_err(),
        "Direct DELETE on incident_timeline must be rejected by database triggers/permissions"
    );

    // 6. Direct database UPDATE on audit_logs MUST fail
    let audit_update_result =
        sqlx::query("UPDATE audit_logs SET action = 'ALTERED' WHERE entity_id = $1")
            .bind(inc_id.to_string())
            .execute(&pool)
            .await;
    assert!(
        audit_update_result.is_err(),
        "Direct UPDATE on audit_logs must be rejected"
    );

    // 7. Direct database DELETE on audit_logs MUST fail
    let audit_delete_result = sqlx::query("DELETE FROM audit_logs WHERE entity_id = $1")
        .bind(inc_id.to_string())
        .execute(&pool)
        .await;
    assert!(
        audit_delete_result.is_err(),
        "Direct DELETE on audit_logs must be rejected"
    );
    })
    .await;
}

#[tokio::test]
async fn test_input_boundaries_and_date_validation() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;

        // 1. Empty title alert -> 400
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "   ",
                    "source": "SIEM"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 2. Oversized title alert (>255 chars) -> 400
        let long_title = "A".repeat(300);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": long_title,
                    "source": "SIEM"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 3. Out of bounds confidence score -> 400
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Valid Title",
                    "source": "SIEM",
                    "confidence_score": 1.5
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 4. Invalid severity enum -> 400
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Valid Title",
                    "source": "SIEM",
                    "severity": "SUPER_CRITICAL_NOT_A_REAL_SEVERITY"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 5. Date filter validation: start_date > end_date -> 400
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/alerts?start_date=2026-12-31T23:59:59Z&end_date=2026-01-01T00:00:00Z")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/incidents?start_date=2026-12-31T23:59:59Z&end_date=2026-01-01T00:00:00Z")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 6. Non-existent UUID -> 404
        let fake_id = Uuid::new_v4();
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", fake_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/incidents/{}", fake_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn test_many_to_many_alert_incident_relationships() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;

        // 1. Create two alerts
        let a1_payload = json!({
            "title": "M2M Shared Alert A1",
            "source": "Network Firewall",
            "severity": "HIGH"
        });
        let a2_payload = json!({
            "title": "M2M Alert A2",
            "source": "EDR",
            "severity": "MEDIUM"
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&a1_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let b1: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert1_id = Uuid::parse_str(b1["id"].as_str().unwrap()).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&a2_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let b2: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert2_id = Uuid::parse_str(b2["id"].as_str().unwrap()).unwrap();

        // 2. Create Incident 1 linked to Alert 1
        let inc1_payload = json!({
            "title": "M2M Incident 1",
            "severity": "HIGH",
            "priority": "P2",
            "alert_ids": [alert1_id]
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inc1_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc1_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc1_id = Uuid::parse_str(inc1_b["id"].as_str().unwrap()).unwrap();

        // 3. Create Incident 2 linked to BOTH Alert 1 and Alert 2
        let inc2_payload = json!({
            "title": "M2M Incident 2",
            "severity": "CRITICAL",
            "priority": "P1",
            "alert_ids": [alert1_id, alert2_id]
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inc2_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc2_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc2_id = Uuid::parse_str(inc2_b["id"].as_str().unwrap()).unwrap();

        // 4. Verify Alert 1 is associated with BOTH Incident 1 and Incident 2 in DB and via API
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", alert1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let a1_fetched: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let associated_incs: Vec<String> = a1_fetched["associated_incident_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            associated_incs.len(),
            2,
            "Alert 1 must have exactly 2 associated incident IDs"
        );
        assert!(associated_incs.contains(&inc1_id.to_string()));
        assert!(associated_incs.contains(&inc2_id.to_string()));

        // Verify GET /api/v1/alerts/:id/incidents
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}/incidents", alert1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let incs_list: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc_ids_list: Vec<String> = incs_list
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(inc_ids_list.len(), 2);
        assert!(inc_ids_list.contains(&inc1_id.to_string()));
        assert!(inc_ids_list.contains(&inc2_id.to_string()));

        // 5. Test duplicate association idempotency (POST /incidents/:id/alerts with alert1 again)
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", inc1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [alert1_id] })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "Duplicate association must be idempotent"
        );

        // 6. Dissociate Alert 1 from Incident 1
        let req = Request::builder()
            .method("DELETE")
            .uri(format!(
                "/api/v1/incidents/{}/alerts/{}",
                inc1_id, alert1_id
            ))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Verify Alert 1 is still associated with Incident 2
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}/incidents", alert1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let incs_remaining: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let remaining_ids: Vec<String> = incs_remaining
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            remaining_ids,
            vec![inc2_id.to_string()],
            "Dissociating from incident 1 must leave association with incident 2 intact"
        );

        // Verify Alert 1 itself was NOT deleted
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", alert1_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "Alert 1 must still exist after unlinking"
        );

        // 7. Verify 404 on invalid IDs
        let fake_id = Uuid::new_v4();
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}/incidents", fake_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", fake_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [alert1_id] })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let req = Request::builder()
            .method("DELETE")
            .uri(format!(
                "/api/v1/incidents/{}/alerts/{}",
                fake_id, alert1_id
            ))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn test_evidence_preservation_and_foreign_key_hardening() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst_token, _) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let pool = state.db.get_pool().await.unwrap();

        // 1. Create alert
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Evidence Preservation Alert",
                    "source": "SIEM",
                    "severity": "HIGH"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let alert_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert_id = Uuid::parse_str(alert_b["id"].as_str().unwrap()).unwrap();

        // 2. Create incident linking alert
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Evidence Preservation Incident",
                    "severity": "HIGH",
                    "priority": "P2",
                    "alert_ids": [alert_id]
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let inc_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let incident_id = Uuid::parse_str(inc_b["id"].as_str().unwrap()).unwrap();

        // 3. Add an investigation note
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "content": "Critical digital evidence note that must not be cascaded away",
                    "note_type": "FORENSIC"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let note_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let note_id = Uuid::parse_str(note_b["id"].as_str().unwrap()).unwrap();

        // 4. Test ON DELETE RESTRICT on incidents: deleting the incident directly MUST fail with FK violation
        let delete_inc_res = sqlx::query("DELETE FROM incidents WHERE id = $1")
            .bind(incident_id)
            .execute(&pool)
            .await;
        assert!(
            delete_inc_res.is_err(),
            "Deleting an incident with evidence must be restricted"
        );
        let err = delete_inc_res.err().unwrap();
        let pg_err = err.as_database_error().expect("Must be database error");
        assert_eq!(
            pg_err.code().as_deref(),
            Some("23503"),
            "Must fail with foreign_key_violation (23503)"
        );

        // 5. Test ON DELETE RESTRICT on alerts: deleting the alert directly MUST fail with FK violation
        let delete_alert_res = sqlx::query("DELETE FROM alerts WHERE id = $1")
            .bind(alert_id)
            .execute(&pool)
            .await;
        assert!(
            delete_alert_res.is_err(),
            "Deleting an alert associated with an incident must be restricted"
        );
        let err = delete_alert_res.err().unwrap();
        let pg_err = err.as_database_error().expect("Must be database error");
        assert_eq!(
            pg_err.code().as_deref(),
            Some("23503"),
            "Must fail with foreign_key_violation (23503)"
        );

        // 6. Test Immutability Triggers (Direct UPDATE and DELETE on evidence tables fail)
        // incident_notes UPDATE
        let note_update_res =
            sqlx::query("UPDATE incident_notes SET content = 'Tampered' WHERE id = $1")
                .bind(note_id)
                .execute(&pool)
                .await;
        assert!(
            note_update_res.is_err(),
            "UPDATE on incident_notes must be blocked by trigger"
        );

        // incident_notes DELETE
        let note_del_res = sqlx::query("DELETE FROM incident_notes WHERE id = $1")
            .bind(note_id)
            .execute(&pool)
            .await;
        assert!(
            note_del_res.is_err(),
            "DELETE on incident_notes must be blocked by trigger/privileges"
        );

        // incident_timeline UPDATE & DELETE
        let timeline_id: Uuid =
            sqlx::query_scalar("SELECT id FROM incident_timeline WHERE incident_id = $1 LIMIT 1")
                .bind(incident_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let tl_update_res =
            sqlx::query("UPDATE incident_timeline SET message = 'Tampered' WHERE id = $1")
                .bind(timeline_id)
                .execute(&pool)
                .await;
        assert!(
            tl_update_res.is_err(),
            "UPDATE on incident_timeline must be blocked by trigger"
        );

        let tl_del_res = sqlx::query("DELETE FROM incident_timeline WHERE id = $1")
            .bind(timeline_id)
            .execute(&pool)
            .await;
        assert!(
            tl_del_res.is_err(),
            "DELETE on incident_timeline must be blocked by trigger/privileges"
        );

        // audit_logs UPDATE & DELETE
        let audit_id: Uuid =
            sqlx::query_scalar("SELECT id FROM audit_logs WHERE entity_id = $1 LIMIT 1")
                .bind(incident_id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
        let audit_update_res =
            sqlx::query("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = $1")
                .bind(audit_id)
                .execute(&pool)
                .await;
        assert!(
            audit_update_res.is_err(),
            "UPDATE on audit_logs must be blocked by trigger"
        );

        let audit_del_res = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_id)
            .execute(&pool)
            .await;
        assert!(
            audit_del_res.is_err(),
            "DELETE on audit_logs must be blocked by trigger"
        );
    })
    .await;
}

#[tokio::test]
async fn test_expanded_rollback_all_seven_mutations() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
    let (_, real_analyst_id) = get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
    let pool = state.db.get_pool().await.unwrap();

    // 1. Alert Creation followed by audit insertion failure
    let alert_req = CreateAlertRequest {
        title: "Rollback Injected Alert".to_string(),
        description: Some("Must be rolled back".to_string()),
        source: "EDR Sensor".to_string(),
        source_type: Some("ENDPOINT".to_string()),
        severity: Some("HIGH".to_string()),
        category: Some("MALWARE".to_string()),
        confidence_score: Some(0.95),
        assigned_analyst_id: Some(real_analyst_id),
        metadata: None,
        detection_timestamp: None,
    };
    let mut tx = pool.begin().await.unwrap();
    let created_alert = AlertRepository::create_tx(&mut tx, &alert_req, Some(real_analyst_id))
        .await
        .unwrap();
    let injected_alert_id = created_alert.id;

    // Failure Injection: Attempt audit log insert with non-existent foreign key user_id
    let fail_audit = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details) VALUES ($1, $2, 'FAIL', 'ALERT', $3, '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4()) // non-existent user_id violates audit_logs_user_id_fkey (code 23503)
    .bind(injected_alert_id.to_string())
    .execute(&mut *tx)
    .await;
    assert!(
        fail_audit.is_err(),
        "Deliberate failure injection must cause database error"
    );
    let pg_err = fail_audit.err().unwrap();
    assert_eq!(
        pg_err.as_database_error().unwrap().code().as_deref(),
        Some("23503")
    );

    // Transaction aborted by PostgreSQL; drop without commit
    drop(tx);

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM alerts WHERE id = $1)")
        .bind(injected_alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        !exists,
        "Alert creation must be completely absent from database after transaction failure"
    );

    // Create a committed base alert for subsequent mutation rollback tests
    let base_alert_id = Uuid::new_v4();
    let base_alert_ident = format!("ALT-BASE-{}", &base_alert_id.to_string()[..8]);
    sqlx::query(
        "INSERT INTO alerts (id, alert_identifier, title, source, severity, category, status, detection_timestamp) VALUES ($1, $2, $3, $4, $5, $6, 'NEW', NOW())"
    )
    .bind(base_alert_id)
    .bind(&base_alert_ident)
    .bind("Base Alert")
    .bind("Test")
    .bind("HIGH")
    .bind("TEST")
    .execute(&pool)
    .await
    .unwrap();

    // 2. Alert Status Update followed by audit insertion failure
    let mut tx = pool.begin().await.unwrap();
    let updated = AlertRepository::update_status_tx(&mut tx, base_alert_id, "INVESTIGATING")
        .await
        .unwrap();
    assert!(updated.is_some());

    // Failure Injection: Subsequent audit log failure
    let fail_audit = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details) VALUES ($1, $2, 'FAIL', 'ALERT', $3, '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(base_alert_id.to_string())
    .execute(&mut *tx)
    .await;
    assert!(fail_audit.is_err());
    drop(tx);

    let status: String = sqlx::query_scalar("SELECT status FROM alerts WHERE id = $1")
        .bind(base_alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        status, "NEW",
        "Alert status must remain 'NEW' in database after audit failure injection"
    );

    // Create a committed base incident for subsequent mutation rollback tests
    let base_inc_id = Uuid::new_v4();
    let base_inc_ident = format!("INC-BASE-{}", &base_inc_id.to_string()[..8]);
    sqlx::query(
        "INSERT INTO incidents (id, incident_identifier, title, severity, priority, status, detection_timestamp) VALUES ($1, $2, $3, $4, $5, 'OPEN', NOW())"
    )
    .bind(base_inc_id)
    .bind(&base_inc_ident)
    .bind("Base Incident")
    .bind("HIGH")
    .bind("P2")
    .execute(&pool)
    .await
    .unwrap();

    // 3. Incident Status Update followed by timeline insertion failure
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE incidents SET status = 'INVESTIGATING' WHERE id = $1")
        .bind(base_inc_id)
        .execute(&mut *tx)
        .await
        .unwrap();

    // Failure Injection: Timeline event insert with invalid foreign key incident_id
    let fail_tl = sqlx::query(
        "INSERT INTO incident_timeline (id, incident_id, event_type, message) VALUES ($1, $2, 'STATUS_CHANGE', 'msg')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4()) // violates incident_timeline_incident_id_fkey (code 23503)
    .execute(&mut *tx)
    .await;
    assert!(fail_tl.is_err());
    drop(tx);

    let inc_status: String = sqlx::query_scalar("SELECT status FROM incidents WHERE id = $1")
        .bind(base_inc_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        inc_status, "OPEN",
        "Incident status must remain 'OPEN' after timeline failure injection"
    );

    // 4. Incident Assignment followed by audit insertion failure
    let mut tx = pool.begin().await.unwrap();
    IncidentRepository::update_assignment_tx(
        &mut tx,
        base_inc_id,
        Some(real_analyst_id),
        Some(real_analyst_id),
    )
    .await
    .unwrap();

    // Failure Injection: Subsequent audit insertion failure
    let fail_audit = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details) VALUES ($1, $2, 'FAIL', 'INCIDENT', $3, '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(base_inc_id.to_string())
    .execute(&mut *tx)
    .await;
    assert!(fail_audit.is_err());
    drop(tx);

    let assigned: Option<Uuid> =
        sqlx::query_scalar("SELECT assigned_analyst_id FROM incidents WHERE id = $1")
            .bind(base_inc_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        assigned, None,
        "Incident assignment must remain None after audit failure injection"
    );

    // 5. Alert Association followed by timeline insertion failure
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO incident_alerts (incident_id, alert_id) VALUES ($1, $2)")
        .bind(base_inc_id)
        .bind(base_alert_id)
        .execute(&mut *tx)
        .await
        .unwrap();

    // Failure Injection: Subsequent timeline failure
    let fail_tl = sqlx::query(
        "INSERT INTO incident_timeline (id, incident_id, event_type, message) VALUES ($1, $2, 'ALERT_LINK', 'msg')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .execute(&mut *tx)
    .await;
    assert!(fail_tl.is_err());
    drop(tx);

    let assoc_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2)",
    )
    .bind(base_inc_id)
    .bind(base_alert_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !assoc_exists,
        "Alert association must not persist after timeline failure injection"
    );

    // 6. Investigation Note Insertion followed by audit insertion failure
    let mut tx = pool.begin().await.unwrap();
    let note = IncidentRepository::add_note_tx(
        &mut tx,
        base_inc_id,
        Some(real_analyst_id),
        "INVESTIGATION",
        "Rollback note content",
    )
    .await
    .unwrap();
    let note_id = note.id;

    // Failure Injection: Subsequent audit insertion failure
    let fail_audit = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details) VALUES ($1, $2, 'FAIL', 'NOTE', $3, '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(note_id.to_string())
    .execute(&mut *tx)
    .await;
    assert!(fail_audit.is_err());
    drop(tx);

    let note_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM incident_notes WHERE id = $1)")
            .bind(note_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !note_exists,
        "Incident note must not persist in database after audit failure injection"
    );

    // 7. Incident Resolution followed by audit insertion failure
    let mut tx = pool.begin().await.unwrap();
    let res_inc = IncidentRepository::resolve_tx(
        &mut tx,
        base_inc_id,
        Some(real_analyst_id),
        "Rollback resolution summary",
        Some("Rollback root cause"),
    )
    .await
    .unwrap();
    assert!(res_inc.is_some());

    // Failure Injection: Subsequent audit insertion failure
    let fail_audit = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details) VALUES ($1, $2, 'FAIL', 'RESOLVE', $3, '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(base_inc_id.to_string())
    .execute(&mut *tx)
    .await;
    assert!(fail_audit.is_err());
    drop(tx);

    let (inc_res_status, inc_res_summary): (String, Option<String>) =
        sqlx::query_as("SELECT status, resolution_summary FROM incidents WHERE id = $1")
            .bind(base_inc_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        inc_res_status, "OPEN",
        "Incident status must remain 'OPEN' after resolution failure injection"
    );
    assert_eq!(
        inc_res_summary, None,
        "Incident resolution summary must remain None after resolution failure injection"
    );
    })
    .await;
}

#[tokio::test]
async fn test_ownership_matrix_and_unassigned_records() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let (analyst1_token, analyst1_id) =
            get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let (analyst2_token, analyst2_id) =
            get_token_and_user_for_role(&sandbox, "SECURITY_ANALYST").await;
        let (manager_token, manager_id) =
            get_token_and_user_for_role(&sandbox, "SOC_MANAGER").await;
        let (admin_token, _) = get_token_and_user_for_role(&sandbox, "ADMIN").await;
        let (viewer_token, _) = get_token_and_user_for_role(&sandbox, "VIEWER").await;

        // --- Unassigned Alert Behavior ---
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", analyst1_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Unassigned Test Alert",
                    "source": "Network",
                    "severity": "MEDIUM"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let alert_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert_id = alert_b["id"].as_str().unwrap();

        // Analyst 2 can view the unassigned alert
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", alert_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Analyst 2 cannot assign the unassigned alert to Analyst 1 (analysts can only self-assign)
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": analyst1_id })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "Analyst cannot assign unassigned alert to another analyst"
        );

        // Analyst 1 can self-assign the unassigned alert
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("authorization", format!("Bearer {}", analyst1_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": analyst1_id })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "Analyst can self-assign unassigned alert"
        );

        // Once assigned to Analyst 1, Analyst 2 CANNOT update its status
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/status", alert_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "INVESTIGATING" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // SOC_MANAGER CAN reassign alert assigned to Analyst 1
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("authorization", format!("Bearer {}", manager_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": manager_id })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "SOC Manager can reassign alert"
        );

        // --- Unassigned Incident Behavior ---
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", analyst1_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Unassigned Test Incident",
                    "severity": "HIGH",
                    "priority": "P2"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let inc_b: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let inc_id = inc_b["id"].as_str().unwrap();

        // Analyst 2 can view unassigned incident
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/incidents/{}", inc_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Analyst 2 can add triage note to unassigned incident
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", inc_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "content": "Initial triage note by Analyst 2",
                    "note_type": "TRIAGE"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        // Analyst 2 self-assigns the incident
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/assign", inc_id))
            .header("authorization", format!("Bearer {}", analyst2_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": analyst2_id })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Now assigned to Analyst 2: Analyst 1 CANNOT update status, note, resolve, or reassign
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", analyst1_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "INVESTIGATING" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", inc_id))
            .header("authorization", format!("Bearer {}", analyst1_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "content": "Unauthorized note" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // ADMIN can update status on any incident
        let req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", inc_id))
            .header("authorization", format!("Bearer {}", admin_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "INVESTIGATING" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "ADMIN can update status of any incident"
        );

        // --- VIEWER Role Verification ---
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Viewer CANNOT CREATE or MUTATE
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", viewer_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Viewer alert attempt",
                    "source": "SIEM"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", viewer_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "title": "Viewer incident attempt"
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", inc_id))
            .header("authorization", format!("Bearer {}", viewer_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "content": "Viewer note" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/resolve", inc_id))
            .header("authorization", format!("Bearer {}", viewer_token))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "resolution_summary": "Viewer resolve" })).unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    })
    .await;
}
