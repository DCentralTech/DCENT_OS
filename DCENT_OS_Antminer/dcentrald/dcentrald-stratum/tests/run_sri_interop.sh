#!/usr/bin/env bash
# =============================================================================
# SRI container interop harness — the REAL run (wave 12, 2026-10-14)
#
# Brings up the pinned SRI reference stack under tests/sri_stack/ (Bitcoin
# Core 31.0 multiprocess node + sv2-tp 1.1.2 + stratumv2/pool_sv2 v0.8.0
# with its embedded Job Declaration Server + stratumv2/translator_sv2
# v0.8.0), then drives OUR production SV2/V1/JD client code against it via
# tests/sri_interop.rs, banks the verbatim transcript under
# , and ALWAYS tears the stack down.
#
# History: this script was a documented-as-blocked stub since wave6d (no
# sanctioned image pulls). The 2026-10-14 lane executed it for real. The
# original PIN POLICY (quarterly bump, never float) still applies — every
# image is referenced by digest in tests/sri_stack/docker-compose.yml.
#
# Usage:
#   ./tests/run_sri_interop.sh --share-difficulty '2^-18' --out NEW_EVIDENCE_DIR  # registered Standard route
#   ./tests/run_sri_interop.sh [EVIDENCE_DIR]     # historical diagnostic
#   KEEP_STACK=1 ./tests/run_sri_interop.sh       # leave containers running (debug)
# Env knobs (see tests/sri_interop.rs): DCENT_SRI_NOMINAL_GHS,
#   DCENT_SRI_GRIND_BUDGET_S, DCENT_SRI_JD_MODE, DCENT_SRI_SETTLE_S.
#
# Laws: localhost binds only; runtime state stays inside the worktree
# (SCRATCH under tests/sri_stack/runtime/, gitignored, deleted on exit);
# the whole run is bounded by `timeout` (default 900 s).
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK_DIR="${HERE}/sri_stack"
REPO_ROOT="$(cd "${HERE}/../../../../.." && pwd)"
qualification=0
network_id=
case "$#" in
  0) EVIDENCE_DIR="${REPO_ROOT}/docs/dev/2026-10-14-sri-interop" ;;
  1) EVIDENCE_DIR="$1" ;;
  2) [[ $1 == --out ]] || { echo "usage: $0 [--out] OUTPUT_DIR" >&2; exit 2; }
     EVIDENCE_DIR="$2" ;;
  4) [[ $1 == --share-difficulty && $2 == '2^-18' && $3 == --out ]] || exit 2
     qualification=1
     EVIDENCE_DIR="$4" ;;
  *) echo "usage: $0 [--share-difficulty 2^-18 --out DIR | --out DIR | DIR]" >&2; exit 2 ;;
esac
stack_started=0
TOTAL_BUDGET_S="${SRI_TOTAL_BUDGET_S:-900}"
BITCOIND_RPC="http://127.0.0.1:18443"
RPC_USER="dcent-sri-interop"
RPC_PASS="regtest-lab-localhost-only"

fail() {
  echo "SRI-INTEROP: $*" >&2
  (( stack_started && !qualification )) || exit 1
  # Bank container state at failure time — a readiness failure without
  # logs is undiagnosable after teardown.
  mkdir -p "${EVIDENCE_DIR}"
  for c in bitcoind sv2tp pool tproxy; do
    docker logs "dcent-sri-${c}" > "${EVIDENCE_DIR}/container-${c}.log" 2>&1 || true
  done
  exit 1
}
note() { echo "SRI-INTEROP: $*"; }

command -v docker >/dev/null 2>&1 || fail "docker unavailable"
if ! docker compose version >/dev/null 2>&1; then
  fail "docker compose plugin missing (harness pins compose v5.6.0, sha256 40343e21ca777173e69cff5dbafeb37c6f81f3b0d57d9e597f036e95eb63e76a — install to ~/.docker/cli-plugins/docker-compose)"
fi

if (( qualification )); then
  [[ ${KEEP_STACK:-0} == 0 ]] || fail "qualification requires teardown"
  # A failed attempt must never inherit an earlier passing receipt.
  mkdir -- "${EVIDENCE_DIR}" || fail "qualification output must be a new directory"
fi
mkdir -p "${EVIDENCE_DIR}" "${STACK_DIR}/runtime"
EVIDENCE_DIR="$(cd "${EVIDENCE_DIR}" && pwd)"
# The historical topology has fixed service names. Preserve a retained stack
# and serialize callers that share these four container names.
exec 9>>"${XDG_RUNTIME_DIR:-/tmp}/dcent-sri-interop-${UID}.lock"
flock -n 9 || fail "another SRI harness owns the fixed service names"
for c in bitcoind sv2tp pool tproxy; do
  if docker container inspect "dcent-sri-${c}" >/dev/null 2>&1; then
    fail "a retained service already owns dcent-sri-${c}"
  fi
done
RUNTIME_DIR="$(mktemp -d "${STACK_DIR}/runtime/run-XXXXXXXX")"
mkdir -p "${RUNTIME_DIR}/tpdata"
cp "${STACK_DIR}/docker_env.example" "${RUNTIME_DIR}/docker_env"

cleanup() {
  local rc=$?
  if [ "${KEEP_STACK:-0}" != "1" ]; then
    note "tearing down the stack"
    if (( stack_started )); then
      (cd "${STACK_DIR}" && SRI_RUNTIME_DIR="${RUNTIME_DIR}" SRI_ENV_FILE="${RUNTIME_DIR}/docker_env" \
         timeout 60 docker compose down >/dev/null 2>&1) || rc=1
    fi
    # Containers write as root into the runtime bind; the lane runs
    # unprivileged, so teardown needs sudo for those files.
    if [[ -n $network_id ]]; then
      docker network rm "$network_id" >/dev/null || rc=1
    fi
    sudo -n rm -rf -- "${RUNTIME_DIR}" || rc=1
  fi
  exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep the host-built binary and its matching libraries. Enter only the
# service network namespace, then drop credentials before running the client.
service_net() {
  local service=$1 pid
  shift
  if (( qualification )); then
    pid=$(docker inspect --format '{{.State.Pid}}' "dcent-sri-$service") || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sudo -n nsenter --target "$pid" --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups -- "$@"
  else
    "$@"
  fi
}
if (( qualification )); then
  export COMPOSE_PROJECT_NAME="dcent-sri-${RUNTIME_DIR##*/}"
  COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME,,}
  export SRI_QUAL_NETWORK="$COMPOSE_PROJECT_NAME"
  export COMPOSE_FILE="${STACK_DIR}/docker-compose.yml:${STACK_DIR}/qualification-compose.yml"
  network_id=$(docker network create --internal --subnet 172.31.201.0/24 "$SRI_QUAL_NETWORK") || fail "cannot create run-owned internal network"
  [[ $(docker network inspect --format '{{.Internal}}' "$network_id") == true ]] || fail "network is not internal"
fi

rpc() {
  service_net bitcoind curl -sf --max-time 10 -u "${RPC_USER}:${RPC_PASS}" \
    -d "{\"jsonrpc\":\"1.0\",\"id\":\"h\",\"method\":\"$1\",\"params\":$2}" \
    "${BITCOIND_RPC}"
}

note "evidence dir: ${EVIDENCE_DIR}"
note "runtime dir:  ${RUNTIME_DIR} (worktree-local, deleted on exit)"

# ── 1. Node first (its IPC consumers must not race the bootstrap) ──────────
# Ordering law (2026-10-14 find): the pool's JDS bootstrap validates a test
# block against the node — mining blocks WHILE it bootstraps races the
# height and kills the pool with TestBlockValidity bad-cb-length. So: start
# bitcoind alone, clear regtest IBD with a freshly-mined tip, THEN start
# the SRI roles.
# Resolve Compose substitutions without expanding the service environments.
resolved_images=$(cd "${STACK_DIR}" && SRI_RUNTIME_DIR="${RUNTIME_DIR}" SRI_ENV_FILE="${RUNTIME_DIR}/docker_env" \
  docker compose config --images) || fail "could not resolve service image names"
mapfile -t images <<< "${resolved_images}"
(( ${#images[@]} == 4 )) || fail "expected four service images"
for img in "${images[@]}"; do
  image_id=$(docker image inspect --format '{{.Id}}' "${img}") || fail "missing local service image: ${img}"
  printf '%s %s\n' "${img}" "${image_id}"
done > "${EVIDENCE_DIR}/preflight-image-ids.txt"

note "starting the preloaded bitcoind image"
stack_started=1
(cd "${STACK_DIR}" && SRI_RUNTIME_DIR="${RUNTIME_DIR}" SRI_ENV_FILE="${RUNTIME_DIR}/docker_env" \
   timeout 240 docker compose up -d --no-build --pull never bitcoind) \
  2>&1 | tee "${EVIDENCE_DIR}/stack-up.log" | tail -3 \
  || fail "bitcoind failed to start (see ${EVIDENCE_DIR}/stack-up.log)"

note "waiting for bitcoind RPC"
rpc_ok=0
for _ in $(seq 1 60); do
  if rpc getblockcount '[]' >/dev/null 2>&1; then rpc_ok=1; break; fi
  sleep 2
done
[ "${rpc_ok}" = "1" ] || fail "bitcoind RPC never came up"
BLOCKS=$(rpc getblockcount '[]' | python3 -c 'import sys,json;print(json.load(sys.stdin)["result"])')
# Target height 24: (a) a fresh timestamped tip clears regtest IBD so both
# sv2-tp and the pool's IPC template paths serve, and (b) heights >= 17 put
# BIP34 height pushes in the 2-byte zone — the pool's JDS mempool bootstrap
# (TestBlockValidity on its own coinbase) failed with `bad-cb-length` on
# chains under ~17 blocks in the 2026-10-14 runs, while the 17+ chain ran
# clean. Empirical pin, not a spec claim.
TARGET_HEIGHT=$(( BLOCKS + 4 )); [ "${TARGET_HEIGHT}" -lt 24 ] && TARGET_HEIGHT=24
note "bitcoind up at height ${BLOCKS}; mining to height ${TARGET_HEIGHT}"
mine_ok=0
for _ in 1 2 3; do
  if rpc generatetoaddress '['"${TARGET_HEIGHT}"',"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]' >/dev/null 2>&1; then
    mine_ok=1; break
  fi
  sleep 3
done
[ "${mine_ok}" = "1" ] || fail "generatetoaddress failed after retries (a fresh tip is required to clear regtest IBD so sv2-tp serves templates)"
note "tip ready at height ${TARGET_HEIGHT}"

note "starting the SRI roles (sv2-tp, pool + embedded JDS, translator)"
(cd "${STACK_DIR}" && SRI_RUNTIME_DIR="${RUNTIME_DIR}" SRI_ENV_FILE="${RUNTIME_DIR}/docker_env" \
   timeout 240 docker compose up -d --no-build --pull never) \
  2>&1 | tee -a "${EVIDENCE_DIR}/stack-up.log" | tail -4 \
  || fail "SRI roles failed to start (see ${EVIDENCE_DIR}/stack-up.log)"

# ── 3. Wait for pool readiness (template received) ─────────────────────────
note "waiting for pool_sv2 to accept connections (template must arrive first)"
sleep 12
pool_ok=0
for _ in $(seq 1 30); do
  if service_net pool timeout 2 bash -c '</dev/tcp/127.0.0.1/3333' 2>/dev/null; then pool_ok=1; break; fi
  sleep 2
done
[ "${pool_ok}" = "1" ] || fail "pool_sv2 :3333 never listened"
service_net pool timeout 2 bash -c '</dev/tcp/127.0.0.1/3334' 2>/dev/null || fail "JDS :3334 never listened"
service_net tproxy timeout 2 bash -c '</dev/tcp/127.0.0.1/34255' 2>/dev/null || fail "translator :34255 never listened"
service_net sv2tp timeout 2 bash -c '</dev/tcp/127.0.0.1/18447' 2>/dev/null || fail "sv2-tp :18447 never listened"
note "stack healthy: pool :3333, JDS :3334, tproxy :34255, sv2-tp :18447, RPC :18443"

if (( qualification )); then
  # Resolve the four running image IDs against the preflight before the client.
  printf 'network %s internal=true\n' "$network_id" > "${EVIDENCE_DIR}/running-topology.txt"
  for service in bitcoind sv2tp pool tproxy; do
    row=$(docker inspect "dcent-sri-$service" --format '{{.Config.Image}} {{.Image}}')
    grep -Fxq -- "$row" "${EVIDENCE_DIR}/preflight-image-ids.txt" || fail "changed service image"
    [[ $(docker inspect --format '{{len .NetworkSettings.Networks}}' "dcent-sri-$service") == 1 ]] || fail "unexpected network"
    actual_network=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}' "dcent-sri-$service")
    [[ $actual_network == "$network_id" ]] || fail "wrong network"
    printf '%s %s network=%s\n' "$service" "$row" "$actual_network" >> "${EVIDENCE_DIR}/running-topology.txt"
  done
  cd "${HERE}/.."
  cargo test --locked --offline --release --features mock-pool --test sri_interop --no-run --message-format=json > "$RUNTIME_DIR/build.jsonl"
  binary=$(python3 -I -c 'import json,sys; rows=(json.loads(s) for s in open(sys.argv[1])); [path]=[r["executable"] for r in rows if r.get("target",{}).get("name")=="sri_interop" and r.get("executable")]; print(path)' "$RUNTIME_DIR/build.jsonl")
  receipt="${EVIDENCE_DIR}/standard-wire.log"
  # Copy only whitelisted mining wire records and the named test result.
  service_net pool env DCENT_SRI_INTEROP=1 DCENT_SRI_POOL_ADDR=127.0.0.1:3333 \
    DCENT_SRI_NOMINAL_GHS=0.000016385 DCENT_SRI_GRIND_BUDGET_S=150 \
    DCENT_SRI_JOB_WAIT_S=60 DCENT_SRI_SETTLE_S=55 NO_COLOR=1 \
    timeout 300 "$binary" --exact sri_mining_standard_channel_e2e --nocapture 2>&1 \
    | sed -nE 's/^.*(WP21_(RX|TX) [0-9a-f]{2} [0-9a-f]+)$/\1/p
               s/^test (sri_mining_standard_channel_e2e) \.\.\..*$/selected \1/p
               /^test result: ok\. 1 passed; 0 failed; 0 ignored; /p' > "$receipt"
  grep -Fxq 'selected sri_mining_standard_channel_e2e' "$receipt" || fail "missing registered selector"
  grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored; ' "$receipt" || fail "registered selector did not pass"
  python3 -I "${STACK_DIR}/qualification_ledger.py" "$receipt" "${EVIDENCE_DIR}/standard-ledger.json"
  cp "${STACK_DIR}/qualification.md" "${EVIDENCE_DIR}/registration.md"
  exit 0
fi

docker logs dcent-sri-bitcoind  > "${EVIDENCE_DIR}/container-bitcoind.log" 2>&1 || true
docker logs dcent-sri-sv2tp     > "${EVIDENCE_DIR}/container-sv2-tp.log" 2>&1    || true
docker logs dcent-sri-pool      > "${EVIDENCE_DIR}/container-pool.log" 2>&1     || true
docker logs dcent-sri-tproxy    > "${EVIDENCE_DIR}/container-tproxy.log" 2>&1   || true

# ── 4. THE INTEROP RUN: our production clients vs the SRI stack ────────────
note "driving DCENT_OS client code against the SRI stack (tests/sri_interop.rs)"
cd "${HERE}/.."
interop_status=0
DCENT_SRI_INTEROP=1 \
DCENT_SRI_POOL_ADDR=127.0.0.1:3333 \
DCENT_SRI_JDS_ADDR=127.0.0.1:3334 \
DCENT_SRI_TP_ADDR=127.0.0.1:18447 \
DCENT_SRI_V1_ADDR=127.0.0.1:34255 \
DCENT_SV2_TP_REQUIRE_NOISE=1 \
  timeout "${TOTAL_BUDGET_S}" \
  env CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_LTO=false \
  cargo test --locked --offline --release --test sri_interop -- --nocapture --test-threads=1 \
  > "${EVIDENCE_DIR}/interop-transcript.log" 2>&1 \
  || interop_status=$?

grep -E "SRI-INTEROP: STAGE|SRI-INTEROP: SKIP|test result" "${EVIDENCE_DIR}/interop-transcript.log" \
  | tee "${EVIDENCE_DIR}/stage-summary.txt" || true

# ── 5. Refresh container logs (post-run) + image inventory receipt ─────────
for c in bitcoind sv2tp pool tproxy; do
  docker logs "dcent-sri-${c}" > "${EVIDENCE_DIR}/container-${c}.log" 2>&1 || true
done
{
  echo "# Image inventory — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for img in stratumv2/pool_sv2@sha256:679e08ae5dd99bac01394b0c592c97f45982d0d9d24e03f460ccd1c2592d3a00 \
             stratumv2/translator_sv2@sha256:a6b7380999fb6048caa269766afc64541880849cec6c34594e48133ca4d454ef; do
    docker inspect "${img}" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "${img} (not inspected)"
  done
  echo "dcent-sri-bitcoind:31.0 (local build: debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587 + bitcoin-31.0-x86_64-linux-gnu.tar.gz sha256:d3e4c58a35b1d0a97a457462c94f55501ad167c660c245cb1ffa565641c65074)"
  echo "dcent-sri-sv2-tp:1.1.2  (local build: debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587 + sv2-tp-1.1.2-x86_64-linux-gnu.tar.gz sha256:927e9a4dc985fe1ad747feca5f1736198d18c138ba46787cdcb8013bf547b57f)"
  for c in sv2tp pool tproxy; do
    docker inspect "dcent-sri-${c}" --format '{{.Name}} {{.Config.Image}} {{.Image}} revision={{with index .Config.Labels "org.opencontainers.image.revision"}}{{.}}{{else}}unpublished{{end}}'
  done
} > "${EVIDENCE_DIR}/image-inventory.txt"

note "evidence banked under ${EVIDENCE_DIR}"
if (( interop_status != 0 )); then
  note "interop failed with exit ${interop_status}; see interop-transcript.log"
fi
exit "${interop_status}"
