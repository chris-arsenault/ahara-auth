#!/usr/bin/env bash
# Smoke checks for the deployed pool trigger.
#
# Invokes the deployed trigger with Cognito-shaped events and requires:
#   - the owner's V1 authentication and token events return unchanged;
#   - the owner's V2 token event receives ahara_apps and ahara_roles;
#   - a user without a grant on a restricted client and an unknown client are refused;
#   - Cognito may invoke the function from the shared pool.
#
# Usage: smoke-pool-trigger.sh <function-name> [reference-function-name]
# Needs AWS credentials (with-cred -- in Sulion) plus the aws CLI and jq.
set -euo pipefail

fn="${1:?function name required}"
ref="${2:-}"
region="${AWS_REGION:-us-east-1}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
failed=0

pool_arn="$(aws ssm get-parameter --region "${region}" --name /ahara/cognito/user-pool-arn --query Parameter.Value --output text)"
owner_sub="$(aws ssm get-parameter --region "${region}" --name /ahara/cognito/owner-subject --query Parameter.Value --output text)"
web_client_id="$(aws ssm get-parameter --region "${region}" --name /ahara-auth/web-client-id --query Parameter.Value --output text)"
client_map="$(aws ssm get-parameter --region "${region}" --name /ahara/auth-trigger/client-map --query Parameter.Value --output text)"
restricted_client_id="$(jq -r 'to_entries | map(select(.value == "grafana" or .value == "harbor")) | .[0].key // empty' <<<"${client_map}")"
if [ -z "${restricted_client_id}" ]; then
  echo "FAIL: client map has no restricted client (grafana or harbor)"
  exit 1
fi

event() {
  jq -n --arg source "$1" --arg user "$2" --arg sub "$3" --arg client "$4" --arg pool "${pool_arn##*/}" '{
    version: "1", triggerSource: $source, region: "us-east-1", userPoolId: $pool,
    userName: $user,
    callerContext: {awsSdkVersion: "aws-sdk-unknown-unknown", clientId: $client},
    request: {userAttributes: {sub: $sub}},
    response: {}
  }'
}

# Prints "ok <payload>" or "error <errorMessage>".
invoke() {
  local name="$1" payload_file="$2" out="${work}/out.json" meta
  meta="$(aws lambda invoke --region "${region}" --function-name "${name}" \
    --cli-binary-format raw-in-base64-out --payload "fileb://${payload_file}" "${out}")"
  if [ "$(jq -r '.FunctionError // empty' <<<"${meta}")" != "" ]; then
    echo "error $(jq -r '.errorMessage' "${out}")"
  else
    echo "ok $(jq -cS . "${out}")"
  fi
}

check() {
  local label="$1" expect="$2" source="$3" user="$4" sub="$5" client="$6" file result want
  file="${work}/event.json"
  event "${source}" "${user}" "${sub}" "${client}" >"${file}"
  result="$(invoke "${fn}" "${file}")"
  case "${expect}" in
    echo) want="ok $(jq -cS . "${file}")"; [ "${result}" = "${want}" ] || { echo "FAIL ${label}: ${result}"; failed=1; return; } ;;
    deny) [ "${result%% *}" = "error" ] || { echo "FAIL ${label}: expected refusal, got ${result%% *}"; failed=1; return; } ;;
  esac
  if [ -n "${ref}" ]; then
    local reference
    reference="$(invoke "${ref}" "${file}")"
    if [ "${result%% *}" != "${reference%% *}" ] || { [ "${result%% *}" = ok ] && [ "${result}" != "${reference}" ]; }; then
      echo "FAIL ${label}: differs from ${ref}: ${reference}"
      failed=1
      return
    fi
  fi
  echo "ok   ${label}"
}

for source in PreAuthentication_Authentication TokenGeneration_Authentication \
  TokenGeneration_HostedAuth TokenGeneration_NewPasswordChallenge \
  TokenGeneration_AuthenticateDevice TokenGeneration_RefreshTokens; do
  check "owner ${source}" echo "${source}" "${owner_sub}" "${owner_sub}" "${web_client_id}"
done
check "no grant" deny PreAuthentication_Authentication ahara-auth-smoke-no-grant "00000000-0000-0000-0000-000000000000" "${restricted_client_id}"
check "no grant refresh" deny TokenGeneration_RefreshTokens ahara-auth-smoke-no-grant "00000000-0000-0000-0000-000000000000" "${restricted_client_id}"
check "unknown client" deny PreAuthentication_Authentication ahara-auth-smoke-no-grant "00000000-0000-0000-0000-000000000000" ahara-auth-smoke-unknown-client

file="${work}/event-v2.json"
event TokenGeneration_Authentication "${owner_sub}" "${owner_sub}" "${web_client_id}" | jq '.version = "2"' >"${file}"
result="$(invoke "${fn}" "${file}")"
if [ "${result%% *}" = ok ] && \
   jq -e '.response.claimsAndScopeOverrideDetails.accessTokenGeneration.claimsToAddOrOverride.ahara_apps | index("account")' <<<"${result#ok }" >/dev/null && \
   jq -e '.response.claimsAndScopeOverrideDetails.accessTokenGeneration.claimsToAddOrOverride.ahara_roles | index("voltaflora:admin")' <<<"${result#ok }" >/dev/null; then
  echo "ok   owner V2 token event gets ahara_apps and ahara_roles"
else
  echo "FAIL owner V2 token event: ${result}"
  failed=1
fi

policy="$(aws lambda get-policy --region "${region}" --function-name "${fn}" --query Policy --output text)"
if jq -e --arg pool "${pool_arn}" '.Statement[] | select(.Principal.Service == "cognito-idp.amazonaws.com" and .Action == "lambda:InvokeFunction" and .Condition.ArnLike["AWS:SourceArn"] == $pool)' <<<"${policy}" >/dev/null; then
  echo "ok   cognito invoke permission"
else
  echo "FAIL cognito invoke permission for ${pool_arn}"
  failed=1
fi

state="$(aws lambda get-function-configuration --region "${region}" --function-name "${fn}" --query '[State,LastUpdateStatus]' --output text)"
if [ "${state}" = "Active	Successful" ]; then
  echo "ok   function state"
else
  echo "FAIL function state: ${state}"
  failed=1
fi

exit "${failed}"
