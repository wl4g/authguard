use super::*;
use crate::model::{AuthorizationConditionSpec, IamActionInfo, IamRoleBindingInfo};

#[test]
fn rejected_replacement_keeps_previous_policy() {
    let runtime = PolicyRuntime::new(IamPolicyInfo::default()).expect("runtime");
    let invalid = IamPolicyInfo {
        actions: vec![IamActionInfo {
            identifier: "job.read".to_string(),
            description: String::new(),
            route_matchers: Vec::new(),
        }],
        roles: vec![IamRoleInfo {
            id: "01a2347d-6784-76d1-8354-b7e7c4e5781a".to_string(),
            name: "Reader".to_string(),
            description: String::new(),
            action_ids: vec!["job.read".to_string()],
        }],
        role_bindings: vec![IamRoleBindingInfo {
            id: "01a2347d-676d-7429-bf25-453db4f1c378".to_string(),
            principal_id: "01a2347d-6776-71a4-b522-042cb0ca3ead".to_string(),
            role_id: "01a2347d-6784-76d1-8354-b7e7c4e5781a".to_string(),
            effect: Effect::Allow,
            resource_urn: "invalid".to_string(),
            conditions: AuthorizationConditionSpec::default(),
        }],
        ..IamPolicyInfo::default()
    };
    assert!(PolicyRuntime::prepare_replacement(invalid, 2).is_err());
    assert_eq!(runtime.catalog().policy().revision, 1);
}
