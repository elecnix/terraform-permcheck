# shellcheck shell=bash
# permcheck_flags fills the array `flags` with the arguments that the check
# step of action.yml passes to terraform-permcheck validate, from the INPUT_*
# environment variables that the step sets.
#
# The policy-file input holds one path per line, so a job that passes one path
# keeps working, a path may hold spaces, and several lines name several
# attached policies. Blank lines and the whitespace around a path are ignored.
permcheck_flags() {
  flags=(validate --cloud "$INPUT_CLOUD" --format "$INPUT_FORMAT")
  [ -n "${INPUT_PLAN_FILE:-}" ] && flags+=(--plan-file "$INPUT_PLAN_FILE")
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    if [ -n "$line" ]; then
      flags+=(--policy-file "$line")
    fi
  done <<< "${INPUT_POLICY_FILE:-}"
  [ -n "${INPUT_BOUNDARY_FILE:-}" ] && flags+=(--boundary-file "$INPUT_BOUNDARY_FILE")
  [ -n "${INPUT_POLICY_FROM_PLAN_OUTPUT:-}" ] && flags+=(--policy-from-plan-output "$INPUT_POLICY_FROM_PLAN_OUTPUT")
  [ -n "${INPUT_POLICY_FROM_STATE_OUTPUT:-}" ] && flags+=(--policy-from-state-output "$INPUT_POLICY_FROM_STATE_OUTPUT")
  [ -n "${INPUT_STATE_FILE:-}" ] && flags+=(--state-file "$INPUT_STATE_FILE")
  [ -n "${INPUT_TERRAFORM_ROOT:-}" ] && flags+=(--terraform-root "$INPUT_TERRAFORM_ROOT")
  [ -n "${INPUT_CONFIG:-}" ] && flags+=(--config "$INPUT_CONFIG")
  [ "${INPUT_EXIT_ZERO:-}" = "true" ] && flags+=(--exit-zero)
  [ "${INPUT_ONLY_REQUIRED:-}" = "true" ] && flags+=(--only-required)
  [ "${INPUT_SHOW_EXCLUDED:-}" = "true" ] && flags+=(--show-excluded)
  [ -n "${INPUT_PRINCIPAL:-}" ] && flags+=(--principal "$INPUT_PRINCIPAL")
  [ -n "${INPUT_STRICT_RESOURCES:-}" ] && flags+=(--strict-resources="$INPUT_STRICT_RESOURCES")
  [ -n "${INPUT_ALLOW_UNRESOLVED_TYPES:-}" ] && flags+=(--allow-unresolved-types="$INPUT_ALLOW_UNRESOLVED_TYPES")
  if [ -n "${INPUT_ARGS:-}" ]; then
    local extra
    read -r -a extra <<< "$INPUT_ARGS"
    flags+=("${extra[@]}")
  fi
  return 0
}
