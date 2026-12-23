#!/usr/bin/env bash
# Installs deploy/ into a throwaway kind cluster and takes a MicroWorkload through its life, with a
# simulated kestreld on the node. The cluster and the image must exist:
#   kind create cluster --name kestrel-e2e
#   docker build -t kestrel-operator:0.1.0 operator
#   bash scripts/operator-e2e.sh path/to/linux/kestreld
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash would rewrite the paths inside the node

kestreld=${1:?usage: operator-e2e.sh <kestreld binary for Linux>}
cluster=${KIND_CLUSTER:-kestrel-e2e}
node=$cluster-control-plane
cd "$(dirname "$0")/.."

k() { kubectl --context "kind-$cluster" "$@"; }
operator() { k -n kestrel-system "$@"; }

on_exit() {
  code=$?
  if [ "$code" -ne 0 ]; then
    echo "=== FAILED, state of the cluster:"
    operator get pods -o wide || true
    operator describe pods | tail -n 25 || true
    operator logs deployment/kestrel-operator --tail=40 || true
    k get microworkloads -o yaml || true
    docker exec "$node" tail -n 30 /var/log/kestreld.log || true
  fi
  exit "$code"
}
trap on_exit EXIT

start_kestreld() {
  docker exec -d "$node" sh -c 'echo $$ >/run/kestreld.pid
    exec kestreld --simulate --state-dir /var/lib/kestrel --listen unix:///run/kestrel/kestreld.sock >>/var/log/kestreld.log 2>&1'
  for _ in $(seq 20); do
    docker exec "$node" test -S /run/kestrel/kestreld.sock && return
    sleep 0.5
  done
  echo "kestreld did not create its socket" >&2
  return 1
}

wait_ready() {
  k wait microworkload/web-api --for="jsonpath={.status.readyReplicas}=$1" --timeout=60s
}

echo "=== kestreld on the node"
docker cp "$kestreld" "$node:/usr/local/bin/kestreld"
docker exec "$node" chmod 755 /usr/local/bin/kestreld
start_kestreld

echo "=== install"
kind load docker-image kestrel-operator:0.1.0 --name "$cluster"
k label node "$node" kestrel.io/operator=true --overwrite
k apply -k deploy
k wait crd/microworkloads.kestrel.io --for=condition=Established --timeout=30s
operator rollout status deployment/kestrel-operator --timeout=60s

echo "=== create, scale"
k apply -f deploy/example-microworkload.yaml
wait_ready 2
k patch microworkload web-api --type=merge -p '{"spec":{"replicas":3}}'
wait_ready 3

echo "=== the operator reconnects after a restart of kestreld"
docker exec "$node" sh -c 'kill "$(cat /run/kestreld.pid)"; rm -f /run/kestrel/kestreld.sock'
start_kestreld
k patch microworkload web-api --type=merge -p '{"spec":{"replicas":1}}'
wait_ready 1

echo "=== delete, with the finalizer"
k delete microworkload web-api --timeout=60s

if operator logs deployment/kestrel-operator | grep -i forbidden; then
  echo "the ClusterRole lacks a permission" >&2
  exit 1
fi
restarts=$(operator get pods -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}')
[ "$restarts" = 0 ] || { echo "the operator restarted: $restarts" >&2; exit 1; }
echo "=== passed"
