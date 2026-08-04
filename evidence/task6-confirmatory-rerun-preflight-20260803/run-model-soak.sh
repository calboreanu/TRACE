#!/bin/zsh
set -u

ROOT=/Users/ws01admin/Desktop/Repos/TRACE-confirmatory-run-20260801
EVIDENCE=${TRACE_SOAK_EVIDENCE_DIR:-"$ROOT/evidence/task6-confirmatory-rerun-preflight-20260803"}
LIMACTL=/opt/homebrew/bin/limactl
SOCKET=/tmp/trace-mlx-agent-build04.sock
DURATION_SECONDS=${1:-145600}
INTERVAL_SECONDS=17
EVENTS="$EVIDENCE/soak-events.jsonl"
STATE="$EVIDENCE/soak-state.json"
RESPONSE=/tmp/trace-rerun-soak-response.json

if [[ -e "$EVENTS" || -e "$STATE" ]]; then
  print -u2 "soak evidence already exists; refusing overwrite"
  exit 2
fi

launch_runs() {
  /bin/launchctl print "gui/$UID/$1" | /usr/bin/awk '/runs =/ {print $3; exit}'
}

write_state() {
  local state_status=$1
  local detail=$2
  local completed=${3:-null}
  /usr/bin/printf '{"schema":"TRACE_RERUN_GATE0_SOAK_V1","status":"%s","detail":"%s","started_utc":"%s","expected_duration_seconds":%d,"expected_end_utc":"%s","completed_utc":%s}\n' \
    "$state_status" "$detail" "$STARTED_UTC" "$DURATION_SECONDS" "$EXPECTED_END_UTC" "$completed" > "$STATE"
}

START_EPOCH=$(/bin/date +%s)
END_EPOCH=$((START_EPOCH + DURATION_SECONDS))
STARTED_UTC=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
EXPECTED_END_UTC=$(/bin/date -u -r "$END_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
MODEL_RUNS=$(launch_runs com.trace.mlx-agent)
BRIDGE_RUNS=$(launch_runs com.trace.mlx-bridge)
write_state RUNNING continuous_comparable_load

sequence=0
while (( $(/bin/date +%s) < END_EPOCH )); do
  sequence=$((sequence + 1))
  request="$EVIDENCE/soak-request-empty.json"
  if (( sequence % 2 == 0 )); then
    request="$EVIDENCE/soak-request-history.json"
  fi

  request_start=$(/bin/date +%s)
  timestamp=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
  metrics=$(
    "$LIMACTL" shell aegis -- bash -lc \
      "curl --silent --show-error --max-time 600 --unix-socket '$SOCKET' -H 'Content-Type: application/json' --data-binary '@$request' -o '$RESPONSE' -w '%{http_code} %{time_total}' http://localhost/v1/propose" \
      2>&1
  )
  command_status=$?
  http_code=${metrics%% *}
  elapsed=${metrics##* }
  current_model_runs=$(launch_runs com.trace.mlx-agent)
  current_bridge_runs=$(launch_runs com.trace.mlx-bridge)

  /usr/bin/printf '{"timestamp":"%s","sequence":%d,"command_status":%d,"http_code":"%s","elapsed_seconds":"%s","model_launches":%s,"bridge_launches":%s}\n' \
    "$timestamp" "$sequence" "$command_status" "$http_code" "$elapsed" "$current_model_runs" "$current_bridge_runs" >> "$EVENTS"

  if (( command_status != 0 )); then
    completed=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
    write_state FAILED transport_failure "\"$completed\""
    exit 2
  fi
  if [[ "$http_code" != "200" && "$http_code" != "502" ]]; then
    completed=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
    write_state FAILED "unexpected_http_$http_code" "\"$completed\""
    exit 2
  fi
  if [[ "$current_model_runs" != "$MODEL_RUNS" || "$current_bridge_runs" != "$BRIDGE_RUNS" ]]; then
    completed=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
    write_state FAILED supervised_service_restarted "\"$completed\""
    exit 2
  fi

  request_end=$(/bin/date +%s)
  sleep_seconds=$((INTERVAL_SECONDS - (request_end - request_start)))
  if (( sleep_seconds > 0 )); then
    /bin/sleep "$sleep_seconds"
  fi
done

COMPLETED_UTC=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
write_state PASSED continuous_comparable_load "\"$COMPLETED_UTC\""
