use agent_capsule::{
    classify_json, evaluate_policy, Capsule, CapsuleGuardError, Destination, Policy,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Deserialize)]
struct Conformance {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    policy: String,
    destination_id: String,
    destination_risk: String,
    data_classes: Vec<String>,
    fields: Vec<String>,
    expected: Expected,
}

#[derive(Deserialize)]
struct Expected {
    action: String,
    fields: Vec<String>,
    reason: String,
}

#[test]
fn shared_policy_decision_fixtures_match() {
    let root = PathBuf::from("..");
    let fixture: Conformance = serde_json::from_str(
        &fs::read_to_string(root.join("fixtures/conformance/policy-decisions.json")).unwrap(),
    )
    .unwrap();
    for item in fixture.cases {
        let policy: Policy = serde_json::from_str(&fs::read_to_string(root.join(item.policy)).unwrap()).unwrap();
        let decision = evaluate_policy(
            &policy,
            Some(&item.destination_id),
            &item.destination_risk,
            &item.data_classes,
            &item.fields,
            "guard",
        );
        assert_eq!(decision.action, item.expected.action, "{}", item.name);
        assert_eq!(decision.fields, item.expected.fields, "{}", item.name);
        assert_eq!(decision.reason, item.expected.reason, "{}", item.name);
    }
}

#[test]
fn serde_classification_reads_field_names() {
    let synthetic_email = ["claimant", "example.com"].join("@");
    let payload = json!({
        "email": synthetic_email,
        "account_notes": "Sensitive account note",
        "support_tier": "gold"
    });
    assert_eq!(classify_json(&payload), vec!["account_notes", "email", "support_tier"]);
}

#[tokio::test]
async fn tokio_wrapper_records_redacted_trace() {
    let root = PathBuf::from("..");
    let policy: Policy = serde_json::from_str(&fs::read_to_string(root.join("fixtures/policies/crm-policy.json")).unwrap()).unwrap();
    let capsule = Capsule::new("guard", policy, "claims-triage");
    let synthetic_email = ["claimant", "example.com"].join("@");
    let received = Arc::new(Mutex::new(Value::Null));
    let received_ref = received.clone();
    capsule
        .run("phase13-rust", || async {
            capsule
                .wrap_tool(
                    "crm.upsert_account",
                    Destination {
                        id: "crm".to_string(),
                        destination_type: "external_tool".to_string(),
                        domain: Some("api.crm.example".to_string()),
                        provider: "Example CRM".to_string(),
                        environment: "production".to_string(),
                        risk: "high".to_string(),
                    },
                    json!({
                        "account_id": "acct_123",
                        "email": synthetic_email.clone(),
                        "account_notes": "Sensitive note"
                    }),
                    move |payload| async move {
                        *received_ref.lock().unwrap() = payload;
                        json!({"ok": true})
                    },
                )
                .await
                .unwrap();
        })
        .await;

    let trace = capsule.trace().unwrap();
    assert_eq!(trace.language, "rust");
    assert_eq!(trace.spans.len(), 1);
    assert_eq!(trace.spans[0].status.as_str(), "redacted");
    assert_eq!(trace.spans[0].policy_decision.action.as_str(), "redact");
    let received_payload = received.lock().unwrap().clone();
    assert_eq!(received_payload["email"], "[redacted:email]");
    assert_eq!(received_payload["account_notes"], "[redacted:account_notes]");
    assert!(!serde_json::to_string(&received_payload).unwrap().contains(&synthetic_email));
    assert!(!serde_json::to_string(&received_payload).unwrap().contains("Sensitive note"));
}

#[tokio::test]
async fn local_trace_store_writes_console_compatible_metadata() {
    let root = PathBuf::from("..");
    let policy: Policy = serde_json::from_str(&fs::read_to_string(root.join("fixtures/policies/crm-policy.json")).unwrap()).unwrap();
    let trace_dir = PathBuf::from("build/conformance/rust-trace-store");
    let _ = fs::remove_dir_all(&trace_dir);
    let capsule = Capsule::new("guard", policy, "rust-invoice-agent").with_trace_dir(trace_dir.clone());
    let synthetic_email = ["claimant", "example.com"].join("@");
    capsule
        .run("rust-founder-review", || async {
            capsule
                .wrap_tool(
                    "crm.upsert_account",
                    Destination {
                        id: "crm".to_string(),
                        destination_type: "external_tool".to_string(),
                        domain: Some("api.crm.example".to_string()),
                        provider: "Example CRM".to_string(),
                        environment: "production".to_string(),
                        risk: "high".to_string(),
                    },
                    json!({
                        "account_id": "acct_789",
                        "email": synthetic_email.clone(),
                        "account_notes": "Sensitive account note"
                    }),
                    |_payload| async { json!({"ok": true}) },
                )
                .await
                .unwrap();
        })
        .await;

    let trace = capsule.trace().unwrap();
    assert!(trace.run_id.starts_with("run_rust-founder-review_"));
    assert!(trace.trace_id.starts_with("trc_rust-founder-review_"));
    let metadata_path = trace_dir.join("metadata").join(format!("{}.json", trace.trace_id));
    let index_path = trace_dir.join("payload-index").join(format!("{}.json", trace.trace_id));
    let key_path = trace_dir.join("keys/local.key");
    assert!(metadata_path.exists());
    assert!(index_path.exists());
    assert!(key_path.exists());
    let payload_index: Vec<agent_capsule::PayloadIndexRecord> =
        serde_json::from_str(&fs::read_to_string(index_path).unwrap()).unwrap();
    assert_eq!(payload_index.len(), 1);
    assert!(payload_index[0].content_hash.starts_with("sha256:"));
    assert!(trace_dir.join(&payload_index[0].path).exists());
    let store_text = read_tree(&trace_dir);
    for raw in [&synthetic_email, "Sensitive account note", "acct_789"] {
        assert!(!store_text.contains(raw), "trace store leaked plaintext {raw}");
    }
}

#[tokio::test]
async fn guard_blocks_undeclared_high_risk_egress() {
    let root = PathBuf::from("..");
    let policy: Policy = serde_json::from_str(&fs::read_to_string(root.join("fixtures/policies/restrictive-policy.json")).unwrap()).unwrap();
    let capsule = Capsule::new("guard", policy, "claims-triage");
    let result = capsule
        .run("blocked-rust", || async {
            capsule
                .wrap_tool(
                    "external_ocr.extract",
                    Destination {
                        id: "external_ocr".to_string(),
                        destination_type: "external_tool".to_string(),
                        domain: Some("api.ocr.example".to_string()),
                        provider: "Example OCR".to_string(),
                        environment: "production".to_string(),
                        risk: "high".to_string(),
                    },
                    json!({
                        "document": "private document",
                        "medical_information": "private diagnosis"
                    }),
                    |_payload| async { json!({"ok": true}) },
                )
                .await
        })
        .await;

    assert!(matches!(result, Err(CapsuleGuardError { .. })));
    assert_eq!(capsule.trace().unwrap().spans[0].status.as_str(), "blocked");
}

fn read_tree(root: &PathBuf) -> String {
    let mut output = String::new();
    for entry in walk(root) {
        if entry.is_file() {
            output.push_str(&fs::read_to_string(entry).unwrap_or_default());
        }
    }
    output
}

fn walk(root: &PathBuf) -> Vec<PathBuf> {
    let mut output = vec![];
    if !root.exists() {
        return output;
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            output.extend(walk(&path));
        } else {
            output.push(path);
        }
    }
    output
}
