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
