#!/usr/bin/env bash
# iPhone 18+ security baseline auditor for iSH / Alpine Linux.
# READ-ONLY: never changes native iOS configuration. Bash, jq, diff required.
set -euo pipefail
umask 077
export LC_ALL=C
usage() {
  cat <<'EOF'
Usage: bash iphone-security-audit.sh [--profile default|mid|high|ultra]
       [--settings path/to/authorized-native-export.json] [--no-clipboard]
       [--status | --compare | --export | --copy-all]
Default is read-only; other profiles compare against desired policy ONLY.
For a first audit: bash iphone-security-audit.sh --profile ultra
EOF
}
profile=default settings= no_clipboard=false command=audit
while (($#)); do
  case "$1" in
    --profile) (($# >= 2)) || { usage >&2; exit 2; }; profile="$2"; shift 2;;
    --settings) (($# >= 2)) || { usage >&2; exit 2; }; settings="$2"; shift 2;;
    --no-clipboard) no_clipboard=true; shift;;
    --status|--compare|--export|--copy-all) command="${1#--}"; shift;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2;;
  esac
done
case "$profile" in default|mid|high|ultra) ;; *) echo 'Invalid profile' >&2; exit 2;; esac
for tool in jq diff date mktemp; do command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }; done
base="${IPHONE_SECURITY_HOME:-./iPhone-Security-History}"
mkdir -p "$base"
runs=("$base"/run-????????)
latest=
if [[ -f "${runs[-1]}/settings.json" ]]; then latest="${runs[-1]}"; fi
if [[ "$command" != audit ]]; then
  [[ -n "$latest" ]] || { echo 'No saved audits yet.' >&2; exit 1; }
  case "$command" in
    status|export) cat "$latest/settings.json";;
    compare) cat "$latest/changes.txt";;
    copy-all)
      [[ -c /dev/clipboard ]] || { echo 'Clipboard device unavailable.' >&2; exit 1; }
      cat "$latest/changes.txt" > /dev/clipboard
      echo 'Report copied.';;
  esac
  exit 0
fi
work=$(mktemp -d "$base/.pending.XXXXXXXX")
lock="$base/.saving"
locked=false
cleanup() {
  if [[ "$locked" == true ]]; then rmdir "$lock" 2>/dev/null || :; fi
  [[ -d "$work" ]] && rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Never infer native iOS version/model from iSH Linux uname or iSH-local network.
jq -n --arg profile "$profile" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{
schema: "vss-it.iphone-security-audit.v1",
captured_at: $at,
platform: "iOS",
minimum_iphone_generation: 18,
profile: $profile,
collector: "iSH sandbox (not privileged iOS access)",
device: {model: null, ios_version: null, hardware_identifier: null},
observations: {},
source: "ish",
native_settings_available: false
}' > "$work/settings.json"
if [[ -n "$settings" ]]; then
  [[ -r "$settings" ]] || { echo "Cannot read settings file: $settings" >&2; exit 1; }
  # Only merge validated JSON objects; never reinterpret exported assertions as verified.
  jq -e 'type=="object" and (keys|length>0)' "$settings" >/dev/null || {
    echo 'Native export must be a nonempty JSON object' >&2; exit 1;
  }
  jq --slurpfile native "$settings" '.native_export = $native[0] | .native_settings_available = true' \
    "$work/settings.json" > "$work/combined.json"
  mv "$work/combined.json" "$work/settings.json"
fi
# Keep requirements distinct from observations. No hidden enforcement claims.
case "$profile" in
  default) jq -n '{passcode:"unchanged",two_factor_authentication:"unchanged",stolen_device_protection:"unchanged",lockdown_mode:"unchanged",app_installation:"unchanged",plain_http:"unchanged",tls_minimum:"unchanged",unapproved_profiles:"unchanged"}' > "$work/policy.json";;
  mid) jq -n '{passcode:"six_digit_minimum",two_factor_authentication:true,stolen_device_protection:true,lockdown_mode:"unchanged",app_installation:"app_store_only",plain_http:"audit",tls_minimum:"1.2",unapproved_profiles:"audit"}' > "$work/policy.json";;
  high) jq -n '{passcode:"alphanumeric",two_factor_authentication:true,stolen_device_protection:true,lockdown_mode:true,app_installation:"restricted",plain_http:"block",tls_minimum:"1.3",unapproved_profiles:"blocked"}' > "$work/policy.json";;
  ultra) jq -n '{passcode:"strong_alphanumeric",two_factor_authentication:true,stolen_device_protection:true,lockdown_mode:true,app_installation:"blocked",plain_http:"block",tls_minimum:"1.3",unapproved_profiles:"blocked"}' > "$work/policy.json";;
esac
# Only explicit verified native-export observations count. Unchecked => unavailable.
jq --slurpfile policy "$work/policy.json" '
 .policy = $policy[0]
 | .strict_review = ($policy[0] | with_entries(
   .key as $key | .value as $want |
   .value = (
     if $want == "unchanged" or $want == "audit" then "not_applicable"
     elif (.native_export.observations[$key] // null) == null then "unavailable"
     else "unavailable" end
   )))
' "$work/settings.json" > "$work/merged"
# jq scope above does not have original native_export inside with_entries: use safe explicit status evidence.
jq --slurpfile policy "$work/policy.json" '
 .policy = $policy[0]
 | . as $full
 | .strict_review = ($policy[0] | with_entries(
   .key as $key | .value as $want |
   .value = (
     if $want == "unchanged" or $want == "audit" then "not_applicable"
     elif ($full.native_export.observations[$key] // null) == null then "unavailable"
     elif ($full.native_export.observations[$key].status // "") != "verified" then "unavailable"
     elif $full.native_export.observations[$key].value == $want then "verified"
     else "violation" end
   )))
' "$work/settings.json" > "$work/merged"
mv "$work/merged" "$work/settings.json"
if ! mkdir "$lock" 2>/dev/null; then echo "Audit locked: $lock" >&2; exit 1; fi
locked=true
shopt -s nullglob
history=("$base"/run-????????)
number=1
report="$work/changes.txt"
if (("${#history[@]}")); then
  last="${history[-1]}"
  number=$((10#${last##*-} + 1))
  jq -S 'del(.captured_at)' "$last/settings.json" > "$work/previous"
  jq -S 'del(.captured_at)' "$work/settings.json" > "$work/current"
  status=0
  diff -u "$work/previous" "$work/current" > "$report" || status=$?
  case $status in
    0) echo 'No changes in accessible recorded configuration.' > "$report";;
    1) ;;
    *) exit "$status";;
  esac
  rm -f "$work/previous" "$work/current"
else
  echo 'Initial baseline recorded; no previous run.' > "$report"
fi
printf '\nPROFILE: %s (audit only; no iOS settings changed)\n' "$profile" >> "$report"
jq -r '.strict_review | to_entries[] | select(.value != "verified" and .value != "not_applicable") | "\(.value): \(.key)"' "$work/settings.json" >> "$report"
((number <= 99999999)) || { echo 'History exhausted' >&2; exit 1; }
printf -v destination '%s/run-%08d' "$base" "$number"
mv "$work" "$destination"
rmdir "$lock"; locked=false
cat "$destination/changes.txt"
if [[ "$no_clipboard" == false && -c /dev/clipboard ]]; then
  if cat "$destination/changes.txt" > /dev/clipboard; then
    echo 'Report copied to iPhone clipboard.' >&2
  fi
fi
echo "Saved $destination/settings.json" >&2
