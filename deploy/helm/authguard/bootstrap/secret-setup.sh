#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'HELP'
Usage: secret-setup.sh [global options] <subcommand> [subcommand options]

Global options:
  --component <authn|authz>      AuthGuard role whose credentials are provisioned
  --env-file <path>              Credential env file
  --secret-name <name>           Secret name (default: authguard-<component>-secrets)
  --dry-run                      Print the plan without applying or exposing credentials
  -h, --help                     Show help
  -V, --version                  Show script version

kubernetes                       Generate a Secret manifest for an existing namespace
  --namespace <ns>               Target namespace (default: default)

gcp                              Publish a Secret Manager version and print Helm values
  --project <project-id>         GCP project ID
  --print-replication-policy-file Print an enterprise replication+CMEK template
  --replication-policy-file <path> Existing replication policy JSON
  --location <region>            Replica region (repeatable)
  --kms-key <resource-name>      CMEK key in the corresponding replica region (repeatable)

aws                              Publish a Secrets Manager version and print Helm values
  --region <primary-region>      Primary region
  --kms-key-id <key-id>          Customer-managed key for the primary secret
  --replica-region <region>      Same-account replica region (repeatable)
  --replica-kms-key-id <key-id>  Key in the corresponding replica region (repeatable)
  --cross-account-replica-arn <arn>  Precreated cross-account replica in the primary region
  --replication-role-arn <arn>   IAM role for cross-account replication
  --replica-restriction <SameOrg|NoRestriction> Cross-account replica restriction

azure                            Write an Azure Key Vault secret and print Helm values
  --vault-name <name>            Key Vault name
  --resource-group <rg>          Key Vault resource group
  --tenant-id <id>               Entra tenant ID
  --print-rbac-template         Print a resource-group ARM role assignment template

alicloud                         Publish an Alibaba Cloud KMS secret and print Helm values
  --kms-instance-id <id>        Primary KMS instance ID
  --region <primary-region>     Primary region
  --replica-instance-id <id>    Preconfigured replica instance ID (up to three)
  --replica-region <region>     Region of the corresponding replica instance

vault                            Publish to Vault KV and print Helm values
  --vault-addr <url>             Vault server address (or VAULT_ADDR)
  --mount <mount>                KV mount point (default: secret)
  --kv-version <1|2>            KV engine version (default: 2)
  --vault-path <path>            Secret path under the mount (defaults to secret name)
  --policy-file <path>           Apply the supplied HCL policy under the secret name
  --print-policy-file            Print a read/list policy template
HELP
}

die() { printf 'secret-setup: %s\n' "$*" >&2; exit 1; }
require_file() { [[ -f $1 && -r $1 ]] || die "$2 must name a readable file"; }
require_tool() { command -v "$1" >/dev/null || die "$1 is required"; }

provider= component= secret_file= name= dry_run=false
namespace=default
project= replication_file= print_replication=false
region= kms= cross_arn= replication_role= restriction=
vault_name= resource_group= tenant_id= print_rbac=false kms_instance=
vault_addr=${VAULT_ADDR:-} mount=secret kv_version=2 vault_path= policy_file= print_policy=false
locations=() kms_keys=() replica_regions=() replica_keys=() replica_instances=() used_options=()
while (($#)); do
  option=$1
  case "$option" in
    -h|--help) usage; exit 0 ;;
    -V|--version) printf 'secret-setup 1.0.0\n'; exit 0 ;;
    kubernetes|gcp|aws|azure|alicloud|vault) [[ -z $provider ]] || die 'specify just one subcommand'; provider=$option; shift ;;
    --dry-run) dry_run=true; shift ;;
    --print-replication-policy-file) print_replication=true; used_options+=(gcp); shift ;;
    --print-policy-file) print_policy=true; used_options+=(vault); shift ;;
    --print-rbac-template) print_rbac=true; used_options+=(azure); shift ;;
    --*)
      [[ -n ${2:-} && $2 != --* ]] || die "$option requires a value"
      case "$option" in
        --component) component=$2 ;;
        --env-file) secret_file=$2 ;;
        --secret-name) name=$2 ;;
        --namespace) namespace=$2; used_options+=(kubernetes) ;;
        --project) project=$2; used_options+=(gcp) ;;
        --replication-policy-file) replication_file=$2; used_options+=(gcp) ;;
        --location) locations+=("$2"); used_options+=(gcp) ;;
        --kms-key) kms_keys+=("$2"); used_options+=(gcp) ;;
        --region) region=$2; used_options+=(aws_or_alicloud) ;;
        --kms-key-id) kms=$2; used_options+=(aws) ;;
        --replica-region) replica_regions+=("$2"); used_options+=(aws_or_alicloud) ;;
        --replica-kms-key-id) replica_keys+=("$2"); used_options+=(aws) ;;
        --cross-account-replica-arn) cross_arn=$2; used_options+=(aws) ;;
        --replication-role-arn) replication_role=$2; used_options+=(aws) ;;
        --replica-restriction) restriction=$2; used_options+=(aws) ;;
        --vault-name) vault_name=$2; used_options+=(azure) ;;
        --resource-group) resource_group=$2; used_options+=(azure) ;;
        --tenant-id) tenant_id=$2; used_options+=(azure) ;;
        --kms-instance-id) kms_instance=$2; used_options+=(alicloud) ;;
        --replica-instance-id) replica_instances+=("$2"); used_options+=(alicloud) ;;
        --vault-addr) vault_addr=$2; used_options+=(vault) ;;
        --mount) mount=$2; used_options+=(vault) ;;
        --kv-version) kv_version=$2; used_options+=(vault) ;;
        --vault-path) vault_path=$2; used_options+=(vault) ;;
        --policy-file) policy_file=$2; used_options+=(vault) ;;
        *) die "unknown option: $option" ;;
      esac
      shift 2 ;;
    *) die "unknown subcommand or option: $option" ;;
  esac
done
[[ -n $provider ]] || { usage >&2; exit 1; }
[[ $component == authn || $component == authz ]] || die '--component must be authn or authz'
name=${name:-authguard-$component-secrets}
for owner in ${used_options[@]+"${used_options[@]}"}; do
  if [[ $owner == aws_or_alicloud && ( $provider == aws || $provider == alicloud ) ]]; then continue; fi
  [[ $owner == "$provider" ]] || die "a $owner option was supplied to $provider"
done
for identifier in "$name" "$namespace" "$project" "$region" "$mount" "$vault_path" "$cross_arn" "$replication_role" "$vault_name" "$resource_group" "$tenant_id"; do
  [[ $identifier =~ ^[a-zA-Z0-9._:/-]*$ ]] || die 'unsupported character in a resource identifier'
done

print_plan() {
  printf 'Would provision %s credentials for %s\n' "$provider" "$name" >&2
}

gcp_policy_template() {
  cat <<'JSON'
{
  "userManaged": {
    "replicas": [
      {"location": "us-west1", "customerManagedEncryption": {"kmsKeyName": "projects/mycorporate-12345-kms-prod/locations/us-west1/keyRings/sm/cryptoKeys/mycorporateSharedKey"}},
      {"location": "us-east1", "customerManagedEncryption": {"kmsKeyName": "projects/mycorporate-12345-kms-prod/locations/us-east1/keyRings/sm/cryptoKeys/mycorporateSharedKey"}}
    ]
  }
}
JSON
}

gcp_replication() {
  local replicas='[]' i
  for ((i=0; i<${#locations[@]}; i++)); do
    [[ ${kms_keys[i]} == projects/*/locations/"${locations[i]}"/keyRings/*/cryptoKeys/* ]] || die 'each GCP CMEK key must match its replica location'
    replicas=$(jq -c --arg location "${locations[i]}" --arg key "${kms_keys[i]}" '. + [{location:$location,customerManagedEncryption:{kmsKeyName:$key}}]' <<<"$replicas")
  done
  jq -n --argjson replicas "$replicas" '{userManaged:{replicas:$replicas}}'
}

vault_policy() {
  printf '# Policy for %s reading its secrets from %s\n# Apply with: vault policy write %s /path/to/%s.hcl\n\n' "$name" "$mount" "$name" "$name"
  printf 'path "%s" {\n  capabilities = ["read"]\n}\n' "$vault_api_path"
  if [[ $kv_version == 2 ]]; then
    printf '\npath "%s/metadata/%s" {\n  capabilities = ["read", "list"]\n}\n' "$mount" "$vault_path"
  fi
}

azure_rbac_template() {
  cat <<'JSON'
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "vaultName": {"type": "string"},
    "principalObjectId": {"type": "string"}
  },
  "variables": {
    "secretsUser": "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7')]"
  },
  "resources": [{
    "type": "Microsoft.Authorization/roleAssignments",
    "apiVersion": "2022-04-01",
    "name": "[guid(resourceId('Microsoft.KeyVault/vaults', parameters('vaultName')), parameters('principalObjectId'), variables('secretsUser'))]",
    "scope": "[format('Microsoft.KeyVault/vaults/{0}', parameters('vaultName'))]",
    "properties": {
      "roleDefinitionId": "[variables('secretsUser')]",
      "principalId": "[parameters('principalObjectId')]",
      "principalType": "ServicePrincipal"
    }
  }]
}
JSON
}

publish_alicloud() (
  require_tool aliyun
  require_tool jq
  umask 077
  local request version operation describe i attempt verified
  request=$(mktemp) || exit 1
  trap 'rm -f -- "$request"' EXIT
  version="v$(date +%s)-$$"
  if describe=$(aliyun kms DescribeSecret --region "$region" --SecretName "$name" 2>&1); then
    [[ $(jq -r .DKMSInstanceId <<<"$describe") == "$kms_instance" ]] || die 'secret belongs to another KMS instance'
    operation=PutSecretValue
  elif [[ $describe == *Forbidden.ResourceNotFound* ]]; then
    operation=CreateSecret
  else
    die 'cannot describe the Alibaba Cloud KMS secret'
  fi
  jq -n --rawfile data "$secret_file" --arg name "$name" --arg version "$version" --arg instance "$kms_instance" --arg operation "$operation" \
    '{SecretName:$name,SecretData:$data,SecretDataType:"text",VersionId:$version} + (if $operation == "CreateSecret" then {DKMSInstanceId:$instance,SecretType:"Generic"} else {} end)' >"$request"
  aliyun kms "$operation" --region "$region" --cli-input-json "$request" >/dev/null 2>&1 || die "Alibaba Cloud KMS $operation failed"

  for ((i=0; i<${#replica_regions[@]}; i++)); do
    verified=false
    for ((attempt=0; attempt<12; attempt++)); do
      if describe=$(aliyun kms DescribeSecret --region "${replica_regions[i]}" --SecretName "$name" 2>/dev/null) &&
        [[ $(jq -r .DKMSInstanceId <<<"$describe") == "${replica_instances[i]}" ]] &&
        aliyun kms ListSecretVersionIds --region "${replica_regions[i]}" --SecretName "$name" --PageSize 100 2>/dev/null |
          jq -e --arg version "$version" 'any(.VersionIds.VersionId[]?; .VersionId == $version)' >/dev/null; then
        verified=true
        break
      fi
      if ((attempt < 11)); then sleep 10; fi
    done
    [[ $verified == true ]] || die "primary version published, but replica ${replica_instances[i]} in ${replica_regions[i]} did not synchronize; check the KMS synchronization task"
  done
)

case "$provider" in
  kubernetes)
    require_file "$secret_file" --env-file
    if [[ $dry_run == true ]]; then print_plan; else
      kubectl -n "$namespace" create secret generic "$name" --from-file="env=$secret_file" --dry-run=client -o yaml
    fi
    ;;
  gcp)
    if [[ $print_replication == true ]]; then gcp_policy_template; exit 0; fi
    [[ -n $project ]] || die '--project is required'
    require_file "$secret_file" --env-file
    [[ ${#locations[@]} == ${#kms_keys[@]} ]] || die 'pair each --location with --kms-key'
    replication= create_policy=(--replication-policy=automatic)
    if [[ -n $replication_file ]]; then
      [[ ${#locations[@]} == 0 ]] || die 'choose a replication policy file or location/key pairs'
      require_file "$replication_file" --replication-policy-file
      create_policy=(--replication-policy-file="$replication_file")
    elif ((${#locations[@]})); then
      require_tool jq
      replication=$(gcp_replication)
      create_policy=(--replication-policy-file=-)
    fi
    resource="projects/$project/secrets/$name/versions/latest"
    if [[ $dry_run == true ]]; then
      print_plan
      printf 'Project: %s; creation policy: %s\n' "$project" "${create_policy[*]}" >&2
      [[ -z $replication ]] || printf '%s\n' "$replication" >&2
    else
      if result=$(gcloud secrets describe "$name" --project "$project" --format='value(name)' 2>&1); then
        [[ $create_policy == --replication-policy=automatic ]] || printf 'Existing GCP replication policy is retained\n' >&2
      elif [[ $result == *NOT_FOUND* ]]; then
        gcloud secrets create "$name" --project "$project" "${create_policy[@]}" <<<"$replication" >&2
      else
        die "cannot describe GCP secret: $result"
      fi
      resource=$(gcloud secrets versions add "$name" --project "$project" --data-file="$secret_file" --format='value(name)')
      [[ $resource == projects/*/secrets/*/versions/* ]] || die 'GCP returned an invalid version resource name'
    fi
    printf 'secrets:\n  provider: gcp\n  gcp:\n    %sSecretName: "%s"\n' "$component" "$resource"
    ;;
  aws)
    [[ -n $region ]] || die '--region is required'
    require_file "$secret_file" --env-file
    [[ ${#replica_keys[@]} == 0 || ${#replica_keys[@]} == ${#replica_regions[@]} ]] || die 'pair each replica region with a key, or omit all replica keys'
    [[ -z $restriction || $restriction == SameOrg || $restriction == NoRestriction ]] || die 'invalid replica restriction'
    if [[ -n $cross_arn ]]; then
      [[ -n $kms && $cross_arn == arn:*:secretsmanager:"$region":*:secret:* ]] || die 'cross-account replication requires a primary CMK and a replica ARN in the primary region'
    elif [[ -n $replication_role || -n $restriction ]]; then
      die 'cross-account options require --cross-account-replica-arn'
    fi
    restriction=${restriction:-SameOrg}
    replicas=()
    for ((i=0; i<${#replica_regions[@]}; i++)); do
      [[ ${replica_regions[i]} =~ ^[a-z0-9-]+$ && ${replica_regions[i]} != "$region" ]] || die 'replica regions must differ from the primary region'
      replica="Region=${replica_regions[i]}"
      if [[ -n ${replica_keys[i]:-} ]]; then
        [[ ${replica_keys[i]} =~ ^[a-zA-Z0-9._:/-]+$ ]] || die 'invalid replica KMS key identifier'
        replica+=",KmsKeyId=${replica_keys[i]}"
      fi
      replicas+=("$replica")
    done
    resource=$name
    if [[ $dry_run == true ]]; then
      print_plan
      printf 'Primary region: %s; regional replicas: %s\n' "$region" "${replicas[*]}" >&2
      [[ -z $cross_arn ]] || printf 'Cross-account replica: %s (%s)\n' "$cross_arn" "$restriction" >&2
    else
      aws_cmd=(aws --no-cli-pager secretsmanager)
      if result=$("${aws_cmd[@]}" describe-secret --region "$region" --secret-id "$name" --query ARN --output text 2>&1); then
        resource=$result
        if [[ -n $kms ]]; then
          "${aws_cmd[@]}" update-secret --region "$region" --secret-id "$resource" --kms-key-id "$kms" --secret-string "file://$secret_file" >/dev/null
        else
          "${aws_cmd[@]}" put-secret-value --region "$region" --secret-id "$resource" --secret-string "file://$secret_file" >/dev/null
        fi
      elif [[ $result == *ResourceNotFoundException* ]]; then
        create_args=(--region "$region" --name "$name" --secret-string "file://$secret_file" --query ARN --output text)
        [[ -z $kms ]] || create_args+=(--kms-key-id "$kms")
        resource=$("${aws_cmd[@]}" create-secret "${create_args[@]}")
      else
        die "cannot describe AWS secret: $result"
      fi
      if ((${#replicas[@]})); then
        existing=$("${aws_cmd[@]}" describe-secret --region "$region" --secret-id "$resource" --query 'ReplicationStatus[].Region' --output text)
        pending=()
        for replica in "${replicas[@]}"; do
          target=${replica#Region=}; target=${target%%,*}
          if ! grep -Fxq -- "$target" < <(tr '\t ' '\n\n' <<<"$existing"); then
            pending+=("$replica")
          fi
        done
        if ((${#pending[@]})); then
          "${aws_cmd[@]}" replicate-secret-to-regions --region "$region" --secret-id "$resource" --add-replica-regions "${pending[@]}" >/dev/null
        fi
      fi
      if [[ -n $cross_arn ]]; then
        associate=(--region "$region" --secret-id "$resource" --cross-account-replica-arn "$cross_arn" --replica-restriction "$restriction")
        [[ -z $replication_role ]] || associate+=(--replication-role-arn "$replication_role")
        "${aws_cmd[@]}" associate-cross-account-replica "${associate[@]}" >/dev/null
      fi
    fi
    printf 'secrets:\n  provider: aws\n  aws:\n    region: "%s"\n    %sSecretName: "%s"\n' "$region" "$component" "$resource"
    ;;
  azure)
    if [[ $print_rbac == true ]]; then azure_rbac_template; exit 0; fi
    [[ -n $vault_name && -n $resource_group && -n $tenant_id ]] || die '--vault-name, --resource-group and --tenant-id are required'
    [[ $name =~ ^[a-zA-Z0-9-]+$ ]] || die 'Azure Key Vault secret names accept letters, digits and hyphens'
    require_file "$secret_file" --env-file
    if [[ $dry_run == true ]]; then
      print_plan
      printf 'Key Vault: %s/%s (%s)\n' "$resource_group" "$vault_name" "$tenant_id" >&2
    else
      actual_tenant=$(az keyvault show --resource-group "$resource_group" --name "$vault_name" --query properties.tenantId -o tsv)
      [[ $actual_tenant == "$tenant_id" ]] || die 'Azure Key Vault tenant does not match --tenant-id'
      az keyvault secret set --vault-name "$vault_name" --name "$name" --file "$secret_file" --encoding utf-8 --output none
    fi
    printf 'secrets:\n  provider: azure\n  azure:\n    vaultName: "%s"\n    tenantId: "%s"\n    %sSecretName: "%s"\n' "$vault_name" "$tenant_id" "$component" "$name"
    ;;
  alicloud)
    [[ $kms_instance =~ ^kst-[a-zA-Z0-9]+$ && -n $region ]] || die '--kms-instance-id and --region are required'
    require_file "$secret_file" --env-file
    [[ ${#replica_instances[@]} == ${#replica_regions[@]} && ${#replica_instances[@]} -le 3 ]] || die 'pair replica instances and regions, up to three'
    for ((i=0; i<${#replica_regions[@]}; i++)); do
      [[ ${replica_instances[i]} =~ ^kst-[a-zA-Z0-9]+$ && ${replica_regions[i]} =~ ^[a-z0-9-]+$ && ${replica_regions[i]} != "$region" ]] || die 'invalid replica instance or region'
      for ((j=0; j<i; j++)); do
        [[ ${replica_regions[j]} != "${replica_regions[i]}" && ${replica_instances[j]} != "${replica_instances[i]}" ]] || die 'replica instances and regions must be unique'
      done
    done
    if [[ $dry_run == true ]]; then
      print_plan
      printf 'Primary KMS instance: %s/%s\n' "$region" "$kms_instance" >&2
      for ((i=0; i<${#replica_regions[@]}; i++)); do
        printf 'Would verify preconfigured replica %s/%s\n' "${replica_regions[i]}" "${replica_instances[i]}" >&2
      done
    else
      publish_alicloud
    fi
    printf 'secrets:\n  provider: alicloud\n  alicloud:\n    kmsInstanceId: "%s"\n    %sSecretName: "%s"\n' "$kms_instance" "$component" "$name"
    ;;
  vault)
    [[ $kv_version == 1 || $kv_version == 2 ]] || die '--kv-version must be 1 or 2'
    vault_path=${vault_path:-$name}
    vault_api_path="$mount/$vault_path"
    [[ $kv_version == 1 ]] || vault_api_path="$mount/data/$vault_path"
    if [[ $print_policy == true ]]; then vault_policy; exit 0; fi
    require_file "$secret_file" --env-file
    [[ -z $policy_file ]] || require_file "$policy_file" --policy-file
    if [[ $dry_run == true ]]; then
      print_plan
      printf 'Vault KV v%s path: %s\n' "$kv_version" "$vault_api_path" >&2
    else
      [[ -z $vault_addr ]] || export VAULT_ADDR=$vault_addr
      vault kv put -mount="$mount" "$vault_path" "env=@$secret_file" >/dev/null
      [[ -z $policy_file ]] || vault policy write "$name" "$policy_file" >&2
    fi
    printf 'secrets:\n  provider: vault\n  vault:\n    %sSecretName: "%s"\n    %sRole: "%s"\n    %sKvVersion: %s\n' "$component" "$vault_api_path" "$component" "$name" "$component" "$kv_version"
    ;;
esac
