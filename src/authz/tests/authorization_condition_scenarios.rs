use authguard_authz::{AuthorizationConditionSpec, EvaluationContext, PrincipalKind};
use authguard_common::model::{
    AuthenticatedPrincipalContext, EntitlementConditions, EntitlementRequestContext,
};
use serde::Deserialize;

const BUSINESS_SCENARIOS: &str =
    include_str!("../../../use-cases/customer-growth-analysis-platform/verifier/scenarios.json");

#[derive(Deserialize)]
struct ScenarioData {
    authz: AuthorizationScenarioSet,
}

#[derive(Deserialize)]
struct AuthorizationScenarioSet {
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    id: String,
    principal_id: String,
    conditions: Option<AuthorizationConditionSpec>,
    #[serde(default)]
    evaluation_context: EvaluationContext,
    gateway_allowed: bool,
}

#[test]
fn shared_business_conditions_match_gateway_decisions() {
    let fixtures: ScenarioData = serde_json::from_str(BUSINESS_SCENARIOS).unwrap();
    let mut count = 0;
    for scenario in fixtures.authz.scenarios {
        let Some(condition) = scenario.conditions else { continue };
        count += 1;
        let source = condition.source_ip.unwrap_or_default();
        let context = scenario.evaluation_context;
        let subject = AuthenticatedPrincipalContext {
            principal_id: scenario.principal_id,
            kind: PrincipalKind::User,
            trusted_claims: context.claims.into_iter().collect(),
            stable_group_ids: Vec::new(),
            acr: None,
            amr: Vec::new(),
            audiences: Vec::new(),
            partitions: Vec::new(),
            tenants: Vec::new(),
            regions: Vec::new(),
            scopes: Vec::new(),
        };
        let method = context.request_method.unwrap_or_default().to_ascii_uppercase();
        let conditions = EntitlementConditions {
            ip_range: source.in_cidr,
            ip_exclude: source.not_in_cidr,
            secure_transport: condition.request.secure_transport,
            subject: (condition.subject.mfa.is_some() || !condition.subject.claims.is_empty())
                .then_some(condition.subject),
            ..Default::default()
        };
        conditions.validate().unwrap();
        let matches_route = condition.request.methods.is_empty()
            || condition.request.methods.iter().any(|value| value.eq_ignore_ascii_case(&method));
        let allowed = matches_route
            && conditions
                .evaluate_verified(&EntitlementRequestContext {
                    method,
                    query: None,
                    headers: &axum::http::HeaderMap::new(),
                    http_context_verified: true,
                    subject: Some(&subject),
                    source_ip: context.source_ip,
                    secure_transport: context.secure_transport,
                    environment: String::new(),
                    now: chrono::Utc::now(),
                })
                .unwrap_or(false);
        assert_eq!(allowed, scenario.gateway_allowed, "scenario {}", scenario.id);
    }
    assert!(count >= 10, "condition matrix must remain substantial");
}

#[test]
fn malformed_excluded_network_is_rejected() {
    assert!(EntitlementConditions { ip_exclude: vec!["10.0.0.0/99".into()], ..Default::default() }
        .validate()
        .is_err());
}
