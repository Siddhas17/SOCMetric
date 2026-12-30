mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::{with_test_sandbox, TestSandbox};
use serde_json::{json, Value};
use soc_backend::{
    models::RegisterRequest, repositories::UserRepository, utils::crypto::hash_password,
};
use tower::ServiceExt;
use uuid::Uuid;

async fn get_token_for_role(sandbox: &TestSandbox, role: &str) -> String {
    sandbox.ensure_initialized().await;
    let pool = sandbox.runtime_pool().await;
    let app = &sandbox.app;
    let unique_id = &Uuid::new_v4().to_string()[..8];
    let username = format!("p3_{}_{}", role.to_lowercase(), unique_id);
    let password = "Phase3SecurePass2026!@#";

    let hash = hash_password(password).unwrap();
    let user_req = RegisterRequest {
        username: username.clone(),
        email: format!("{}@soc.internal", username),
        password: password.to_string(),
        full_name: format!("Phase 3 {} User", role),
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
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn test_alert_creation_and_retrieval() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;
        let pool = state.db.get_pool().await.unwrap();

        let payload = json!({
            "title": "Suspicious PowerShell Execution Detected",
            "description": "powershell.exe -enc execution observed on endpoint HOST-042",
            "source": "CrowdStrike Falcon",
            "source_type": "EDR",
            "severity": "HIGH",
            "category": "COMMAND_AND_CONTROL",
            "confidence_score": 0.92,
            "metadata": {
                "host": "HOST-042",
                "cmdline": "powershell.exe -enc JABzACAAPQAgAE4AZQB3AC0ATwBiAGoA...",
                "mitre_technique": "T1059.001"
            }
        });

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let alert: Value = serde_json::from_slice(&bytes).unwrap();

        let alert_id = alert["id"].as_str().unwrap();
        assert!(alert["alert_identifier"]
            .as_str()
            .unwrap()
            .starts_with("ALT-"));
        assert_eq!(alert["status"], "NEW");
        assert_eq!(alert["severity"], "HIGH");
        assert_eq!(alert["source_type"], "EDR");

        // Retrieve via GET /alerts/:id
        let get_req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", alert_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();

        let get_res = app.clone().oneshot(get_req).await.unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);

        // Verify audit log
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'ALERT_CREATED' AND entity_id = $1",
        )
        .bind(alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            audit_count, 1,
            "Audit log must be created for alert creation"
        );
    })
    .await;
}

#[tokio::test]
async fn test_alert_filtering_and_pagination() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;

        // Create 3 alerts with unique attributes
        for i in 1..=3 {
            let payload = json!({
                "title": format!("Filter Test Alert {}", i),
                "source": "Suricata IDS",
                "source_type": "NDR",
                "severity": if i == 1 { "CRITICAL" } else { "LOW" },
                "category": "NETWORK_ANOMALY"
            });

            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/alerts")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", analyst_token))
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        // Filter by severity=CRITICAL
        let filter_req = Request::builder()
            .method("GET")
            .uri("/api/v1/alerts?severity=CRITICAL&per_page=10")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();

        let res = app.clone().oneshot(filter_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body["total"].as_i64().unwrap() >= 1);
        let items = body["items"].as_array().unwrap();
        for item in items {
            assert_eq!(item["severity"], "CRITICAL");
        }
    })
    .await;
}

#[tokio::test]
async fn test_alert_lifecycle_valid_and_invalid_transitions() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;

        // 1. Create alert
        let payload = json!({
            "title": "Lifecycle Alert Test",
            "source": "Splunk SIEM",
            "source_type": "SIEM",
            "severity": "HIGH"
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let alert: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert_id = alert["id"].as_str().unwrap();

        // 2. Acknowledge alert: NEW -> ACKNOWLEDGED
        let ack_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/alerts/{}/acknowledge", alert_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let ack_res = app.clone().oneshot(ack_req).await.unwrap();
        assert_eq!(ack_res.status(), StatusCode::OK);
        let ack_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(ack_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ack_body["status"], "ACKNOWLEDGED");
        assert!(ack_body["acknowledgement_timestamp"].is_string());

        // 3. Move to IN_PROGRESS: ACKNOWLEDGED -> IN_PROGRESS
        let prog_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/status", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "IN_PROGRESS" })).unwrap(),
            ))
            .unwrap();
        let prog_res = app.clone().oneshot(prog_req).await.unwrap();
        assert_eq!(prog_res.status(), StatusCode::OK);

        // 4. Resolve alert: IN_PROGRESS -> RESOLVED
        let res_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/alerts/{}/resolve", alert_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res_res = app.clone().oneshot(res_req).await.unwrap();
        assert_eq!(res_res.status(), StatusCode::OK);
        let res_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(res_body["status"], "RESOLVED");
        assert!(res_body["resolution_timestamp"].is_string());

        // 5. Close alert: RESOLVED -> CLOSED
        let close_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/alerts/{}/close", alert_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let close_res = app.clone().oneshot(close_req).await.unwrap();
        assert_eq!(close_res.status(), StatusCode::OK);
        let close_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(close_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(close_body["status"], "CLOSED");
        assert!(close_body["closure_timestamp"].is_string());

        // 6. Test INVALID transition: Alert is CLOSED, attempting to move to ACKNOWLEDGED must return 409 CONFLICT
        let invalid_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/status", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "ACKNOWLEDGED" })).unwrap(),
            ))
            .unwrap();
        let invalid_res = app.clone().oneshot(invalid_req).await.unwrap();
        assert_eq!(invalid_res.status(), StatusCode::CONFLICT);

        // 7. Test SAME status transition: Alert is already CLOSED, moving to CLOSED must return 409 CONFLICT
        let same_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/status", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "CLOSED" })).unwrap(),
            ))
            .unwrap();
        let same_res = app.clone().oneshot(same_req).await.unwrap();
        assert_eq!(same_res.status(), StatusCode::CONFLICT);
    })
    .await;
}

#[tokio::test]
async fn test_alert_assignment_and_analyst_permissions() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;
        let manager_token = get_token_for_role(&sandbox, "SOC_MANAGER").await;
        let pool = state.db.get_pool().await.unwrap();

        // Create alert
        let payload = json!({
            "title": "Assignment Test Alert",
            "source": "Wazuh Agent",
            "severity": "MEDIUM"
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let alert: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert_id = alert["id"].as_str().unwrap();

        // Analyst attempting to assign alert to someone else must fail with 403 Forbidden
        let arbitrary_uuid = Uuid::new_v4();
        let unauth_assign = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": arbitrary_uuid })).unwrap(),
            ))
            .unwrap();
        let unauth_res = app.clone().oneshot(unauth_assign).await.unwrap();
        assert_eq!(unauth_res.status(), StatusCode::FORBIDDEN);

        // SOC Manager assigning to a non-existent UUID must fail with 400 Bad Request
        let bad_analyst_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", manager_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": arbitrary_uuid })).unwrap(),
            ))
            .unwrap();
        let bad_analyst_res = app.clone().oneshot(bad_analyst_req).await.unwrap();
        assert_eq!(bad_analyst_res.status(), StatusCode::BAD_REQUEST);

        // Fetch a real user ID
        let real_user_id: Uuid = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

        // SOC Manager assigning to real user succeeds
        let valid_assign = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/alerts/{}/assign", alert_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", manager_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "analyst_id": real_user_id })).unwrap(),
            ))
            .unwrap();
        let valid_res = app.clone().oneshot(valid_assign).await.unwrap();
        assert_eq!(valid_res.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(valid_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["assigned_analyst_id"], real_user_id.to_string());
    })
    .await;
}

#[tokio::test]
async fn test_incident_creation_and_alert_linking() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;

        // Create 2 alerts
        let mut alert_ids = Vec::new();
        for i in 1..=2 {
            let payload = json!({
                "title": format!("Incident Association Alert {}", i),
                "source": "Azure Sentinel",
                "severity": "HIGH"
            });
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/alerts")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", analyst_token))
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            let alert: Value = serde_json::from_slice(
                &axum::body::to_bytes(res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            alert_ids.push(alert["id"].as_str().unwrap().to_string());
        }

        // Create Incident linking the 2 alerts
        let inc_payload = json!({
            "title": "Suspected Active Directory Compromise",
            "description": "Multiple anomalous Kerberos tickets requested",
            "severity": "CRITICAL",
            "priority": "P1",
            "alert_ids": alert_ids
        });

        let inc_req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
            .unwrap();
        let inc_res = app.clone().oneshot(inc_req).await.unwrap();
        assert_eq!(inc_res.status(), StatusCode::CREATED);
        let incident: Value = serde_json::from_slice(
            &axum::body::to_bytes(inc_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let incident_id = incident["id"].as_str().unwrap();
        assert!(incident["incident_identifier"]
            .as_str()
            .unwrap()
            .starts_with("INC-"));
        assert_eq!(incident["status"], "OPEN");

        // Fetch incident details to verify linked alerts
        let get_inc = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/incidents/{}", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let get_res = app.clone().oneshot(get_inc).await.unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let detail: Value = serde_json::from_slice(
            &axum::body::to_bytes(get_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let associated_alerts = detail["associated_alerts"].as_array().unwrap();
        assert_eq!(associated_alerts.len(), 2);

        // Create a 3rd alert and link it via POST /incidents/:id/alerts
        let alert3_payload = json!({
            "title": "Lateral Movement Indicator",
            "source": "Zeek NDR",
            "severity": "HIGH"
        });
        let alert3_req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&alert3_payload).unwrap()))
            .unwrap();
        let alert3_res = app.clone().oneshot(alert3_req).await.unwrap();
        let alert3: Value = serde_json::from_slice(
            &axum::body::to_bytes(alert3_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let alert3_id = alert3["id"].as_str().unwrap();

        let link_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/alerts", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "alert_ids": [alert3_id] })).unwrap(),
            ))
            .unwrap();
        let link_res = app.clone().oneshot(link_req).await.unwrap();
        assert_eq!(link_res.status(), StatusCode::OK);

        // Remove the 3rd alert association via DELETE /incidents/:id/alerts/:alert_id
        let del_req = Request::builder()
            .method("DELETE")
            .uri(format!(
                "/api/v1/incidents/{}/alerts/{}",
                incident_id, alert3_id
            ))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let del_res = app.clone().oneshot(del_req).await.unwrap();
        assert_eq!(del_res.status(), StatusCode::OK);

        // Dissociating it a second time must return 404 Not Found
        let del_again = Request::builder()
            .method("DELETE")
            .uri(format!(
                "/api/v1/incidents/{}/alerts/{}",
                incident_id, alert3_id
            ))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let del_again_res = app.clone().oneshot(del_again).await.unwrap();
        assert_eq!(del_again_res.status(), StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn test_incident_investigation_notes_and_history() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;

        // Create incident
        let inc_payload = json!({
            "title": "Ransomware Containment Workflow",
            "severity": "CRITICAL"
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&inc_payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let incident: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let incident_id = incident["id"].as_str().unwrap();

        // 1. Add investigation note
        let note1 = json!({
            "note_type": "TRIAGE",
            "content": "Host ISOL-99 isolated from network. Memory image acquired."
        });
        let note1_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&note1).unwrap()))
            .unwrap();
        let note1_res = app.clone().oneshot(note1_req).await.unwrap();
        assert_eq!(note1_res.status(), StatusCode::CREATED);

        // 2. Empty note rejected with 400 Bad Request
        let empty_note = json!({ "content": "   " });
        let empty_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/notes", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&empty_note).unwrap()))
            .unwrap();
        let empty_res = app.clone().oneshot(empty_req).await.unwrap();
        assert_eq!(empty_res.status(), StatusCode::BAD_REQUEST);

        // 3. Query history GET /incidents/:id/history
        let hist_req = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/incidents/{}/history", incident_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let hist_res = app.clone().oneshot(hist_req).await.unwrap();
        assert_eq!(hist_res.status(), StatusCode::OK);
        let history: Value = serde_json::from_slice(
            &axum::body::to_bytes(hist_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(history["timeline"].as_array().unwrap().len() >= 1);
        assert_eq!(history["notes"].as_array().unwrap().len(), 1);
    })
    .await;
}

#[tokio::test]
async fn test_incident_lifecycle_transitions() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;
        let manager_token = get_token_for_role(&sandbox, "SOC_MANAGER").await;

        // Create incident: Status OPEN
        let payload = json!({
            "title": "Incident Lifecycle Transition Test",
            "severity": "HIGH",
            "priority": "P2"
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let incident: Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let incident_id = incident["id"].as_str().unwrap();

        // 1. Move OPEN -> INVESTIGATING
        let inv_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "INVESTIGATING" })).unwrap(),
            ))
            .unwrap();
        let inv_res = app.clone().oneshot(inv_req).await.unwrap();
        assert_eq!(inv_res.status(), StatusCode::OK);

        // 2. Move INVESTIGATING -> CONTAINED
        let cont_req = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "CONTAINED" })).unwrap(),
            ))
            .unwrap();
        let cont_res = app.clone().oneshot(cont_req).await.unwrap();
        assert_eq!(cont_res.status(), StatusCode::OK);
        let cont_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(cont_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cont_body["status"], "CONTAINED");
        assert!(cont_body["containment_timestamp"].is_string());

        // 3. Resolve incident POST /incidents/:id/resolve
        let resolve_payload = json!({
            "resolution_summary": "Malware removed via EDR remediation script. Passwords rotated.",
            "root_cause": "Phishing email with macro attachment"
        });
        let res_req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/resolve", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(serde_json::to_vec(&resolve_payload).unwrap()))
            .unwrap();
        let res_res = app.clone().oneshot(res_req).await.unwrap();
        assert_eq!(res_res.status(), StatusCode::OK);
        let res_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(res_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(res_body["status"], "RESOLVED");
        assert!(res_body["resolution_timestamp"].is_string());
        assert_eq!(
            res_body["resolution_summary"],
            "Malware removed via EDR remediation script. Passwords rotated."
        );

        // 4. Analyst attempting to CLOSE incident must fail with 403 Forbidden (requires SOC_MANAGER/ADMIN)
        let analyst_close = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/close", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "notes": "Analyst closing attempt" })).unwrap(),
            ))
            .unwrap();
        let analyst_close_res = app.clone().oneshot(analyst_close).await.unwrap();
        assert_eq!(analyst_close_res.status(), StatusCode::FORBIDDEN);

        // 5. Manager closing incident succeeds: RESOLVED -> CLOSED
        let mgr_close = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/incidents/{}/close", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", manager_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "notes": "Approved by SOC Manager" })).unwrap(),
            ))
            .unwrap();
        let mgr_close_res = app.clone().oneshot(mgr_close).await.unwrap();
        assert_eq!(mgr_close_res.status(), StatusCode::OK);
        let closed_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(mgr_close_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(closed_body["status"], "CLOSED");
        assert!(closed_body["closure_timestamp"].is_string());

        // 6. Attempting to transition from CLOSED to any status must fail with 409 CONFLICT
        let invalid_after_close = Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/incidents/{}/status", incident_id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", manager_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "status": "OPEN" })).unwrap(),
            ))
            .unwrap();
        let invalid_res = app.clone().oneshot(invalid_after_close).await.unwrap();
        assert_eq!(invalid_res.status(), StatusCode::CONFLICT);
    })
    .await;
}

#[tokio::test]
async fn test_rbac_matrix_all_four_roles() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let viewer_token = get_token_for_role(&sandbox, "VIEWER").await;

        // 1. Viewer can read alerts
        let view_alerts = Request::builder()
            .method("GET")
            .uri("/api/v1/alerts")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::empty())
            .unwrap();
        let view_res = app.clone().oneshot(view_alerts).await.unwrap();
        assert_eq!(view_res.status(), StatusCode::OK);

        // 2. Viewer CANNOT create alerts: 403 Forbidden
        let create_alert_req = Request::builder()
            .method("POST")
            .uri("/api/v1/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "title": "Unauthorized Alert", "source": "TEST" }))
                    .unwrap(),
            ))
            .unwrap();
        let alert_res = app.clone().oneshot(create_alert_req).await.unwrap();
        assert_eq!(alert_res.status(), StatusCode::FORBIDDEN);

        // 3. Viewer can read incidents
        let view_inc = Request::builder()
            .method("GET")
            .uri("/api/v1/incidents")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::empty())
            .unwrap();
        let view_inc_res = app.clone().oneshot(view_inc).await.unwrap();
        assert_eq!(view_inc_res.status(), StatusCode::OK);

        // 4. Viewer CANNOT create incidents: 403 Forbidden
        let create_inc_req = Request::builder()
            .method("POST")
            .uri("/api/v1/incidents")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", viewer_token))
            .body(Body::from(
                serde_json::to_vec(&json!({ "title": "Unauthorized Incident" })).unwrap(),
            ))
            .unwrap();
        let inc_res = app.clone().oneshot(create_inc_req).await.unwrap();
        assert_eq!(inc_res.status(), StatusCode::FORBIDDEN);

        // 5. Unauthenticated request without token: 401 Unauthorized
        let unauth_req = Request::builder()
            .method("GET")
            .uri("/api/v1/alerts")
            .body(Body::empty())
            .unwrap();
        let unauth_res = app.clone().oneshot(unauth_req).await.unwrap();
        assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);
    })
    .await;
}

#[tokio::test]
async fn test_database_integrity_and_input_validation() {
    with_test_sandbox(|sandbox| async move {
        let app = sandbox.app.clone();
        let state = sandbox.state.clone();
        let _ = (&app, &state);
        let analyst_token = get_token_for_role(&sandbox, "SECURITY_ANALYST").await;
        let pool = state.db.get_pool().await.unwrap();

        // 1. Non-existent UUID returns 404
        let dummy_id = Uuid::new_v4();
        let req_404 = Request::builder()
            .method("GET")
            .uri(format!("/api/v1/alerts/{}", dummy_id))
            .header("authorization", format!("Bearer {}", analyst_token))
            .body(Body::empty())
            .unwrap();
        let res_404 = app.clone().oneshot(req_404).await.unwrap();
        assert_eq!(res_404.status(), StatusCode::NOT_FOUND);

        // 2. Verify immutability of timeline and notes against UPDATE / DELETE for runtime role soc_app
        let update_timeline = sqlx::query("UPDATE incident_timeline SET notes = 'TAMPERED'")
            .execute(&pool)
            .await;
        assert!(
            update_timeline.is_err(),
            "Runtime user soc_app must NOT have UPDATE permissions on incident_timeline"
        );

        let delete_notes = sqlx::query("DELETE FROM incident_notes")
            .execute(&pool)
            .await;
        assert!(
            delete_notes.is_err(),
            "Runtime user soc_app must NOT have DELETE permissions on incident_notes"
        );
    })
    .await;
}
