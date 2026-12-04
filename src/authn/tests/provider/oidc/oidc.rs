use serde_json::json;

use super::OidcProvider;

#[test]
fn validates_string_and_array_audiences() {
    let accepted = vec!["customer-growth".to_string()];
    assert!(OidcProvider::has_accepted_audience(&json!({"aud": "customer-growth"}), &accepted));
    assert!(OidcProvider::has_accepted_audience(
        &json!({"aud": ["account", "customer-growth"]}),
        &accepted
    ));
    assert!(!OidcProvider::has_accepted_audience(&json!({"aud": "other"}), &accepted));
    assert!(!OidcProvider::has_accepted_audience(&json!({}), &accepted));
}
