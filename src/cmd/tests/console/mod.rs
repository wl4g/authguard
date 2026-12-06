use super::*;

#[test]
fn maps_api_resources_to_versioned_api_paths() {
    assert_eq!(collection_path(MutableResource::Role), "/api/v1/roles");
    assert_eq!(item_path(ItemResource::Principal, "P123"), "/api/v1/principals/P123");
    assert_eq!(delete_item_path(DeleteResource::RoleBinding, "rb-1"), "/api/v1/role-bindings/rb-1");
}

#[test]
fn parses_batch_api_command() {
    let command = InteractiveCommand::try_parse_from(["list", "principals", "--limit", "5"])
        .expect("valid API command");
    assert!(matches!(command.operation, ConsoleOperation::List { limit: 5, .. }));
}

#[test]
fn console_requires_an_https_origin_without_credentials() {
    assert!(ConsoleClient::new("https://authguard.namespace.svc:9090", "token".into()).is_ok());
    for endpoint in [
        "http://authguard.namespace.svc:9090",
        "https://user:password@authguard.namespace.svc:9090",
        "https://authguard.namespace.svc:9090/api/v1",
        "https://authguard.namespace.svc:9090?token=secret",
        "https://authguard.namespace.svc:9090#fragment",
    ] {
        assert!(ConsoleClient::new(endpoint, "token".into()).is_err());
    }
}
