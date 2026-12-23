#!/usr/bin/env bash
# The admission policies and deploy/base on a kind cluster with Kyverno, checking what reading the files cannot:
#   1. Kyverno 1.20 accepts the policies, and refuses each test pod in policies/tests that the policies should
#      refuse, naming the policy; it admits the others, and anything outside the ai-gateway namespace.
#   2. A Deployment that breaks a rule is refused when it is applied, not later when its pods cannot be made.
#   3. The signature policy admits the gateway image that build-sign.yml signed on main, rewrites its tag to the
#      digest it verified, and refuses an image it cannot verify, in init and debug containers too.
#   4. deploy/base starts under its restricted Pod Security level, and its network policy admits only namespaces
#      labelled gateway-access=allowed.
# It creates its own cluster and talks only to that cluster's context, never the current one.
set -euo pipefail
cd "$(dirname "$0")/.."
. e2e/versions.env
k() { kubectl --context "kind-$KIND_CLUSTER" "$@"; }
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; exit 1; }
# Kyverno's deployments report Available a little before its webhook answers, and a policy cannot be created until
# it does. Retry only that; any other refusal stays an error.
apply_policy() {
  for _ in $(seq 30); do
    if out=$(k apply -f "$1" 2>&1); then echo "$out"; return; fi
    case "$out" in *"failed calling webhook"*) sleep 4 ;; *) fail "$1: $out" ;; esac
  done
  fail "$1: Kyverno's webhook did not answer: $out"
}
repo=ghcr.io/sunilmehta-si/ai-devsecops-cicd

kind create cluster --name "$KIND_CLUSTER" --image "$KIND_NODE_IMAGE" --wait 120s
curl -sSfL -o "$RUNNER_TEMP/kyverno.yaml" \
  "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"
echo "${KYVERNO_INSTALL_SHA256}  $RUNNER_TEMP/kyverno.yaml" | sha256sum -c -
k apply --server-side -f "$RUNNER_TEMP/kyverno.yaml" > /dev/null
k -n kyverno wait --for=condition=Available deployment --all --timeout=300s
ok "Kyverno ${KYVERNO_VERSION} is running"

# Without the restricted Pod Security label for now: that check runs before Kyverno's and would refuse most test
# pods itself, so they would prove nothing about the policies.
k create namespace ai-gateway
apply_policy policies/kyverno/pod-hardening.yaml
apply_policy policies/kyverno/registry-and-resources.yaml
ok "Kyverno accepts the validating policies"

# A policy takes effect a moment after it is created. Wait until a pod it must refuse is refused.
python3 e2e/pods.py privileged > "$RUNNER_TEMP/probe.yaml"
for _ in $(seq 60); do
  case "$(k apply --dry-run=server -f "$RUNNER_TEMP/probe.yaml" 2>&1)" in *pod-hardening*) break ;; esac
  sleep 2
done

for name in $(python3 e2e/pods.py --names); do
  expect=$(python3 e2e/pods.py --verdict "$name")   # "admit" or the name of the policy that must refuse it
  if out=$(python3 e2e/pods.py "$name" | k apply --dry-run=server -f - 2>&1); then got=admit; else got=$out; fi
  if [ "$expect" = admit ]; then
    [ "$got" = admit ] || fail "$name was refused: $got"
  else
    case "$got" in *"$expect"*) ;; *) fail "$name: expected $expect to refuse it, got: $got" ;; esac
  fi
done
ok "every test pod got the verdict policies/tests gives it ($(python3 e2e/pods.py --names | wc -w) pods)"

out=$(python3 e2e/pods.py privileged --as-deployment | k apply --dry-run=server -f - 2>&1) \
  && fail "a Deployment with a privileged container was admitted"
case "$out" in *pod-hardening*) ;; *) fail "the Deployment was refused for another reason: $out" ;; esac
ok "a Deployment that breaks a rule is refused when it is applied"

# The newest image build-sign.yml signed from main. It tags each image with its commit and pushes it first, then scans
# it and signs it, so a tag alone does not say the image was signed: the scan may have refused it, and on main that
# workflow runs at the same time as this one, so the newest commit's image is often still waiting for its signature.
token=$(curl -sSf "https://ghcr.io/token?scope=repository:sunilmehta-si/ai-devsecops-cicd:pull&service=ghcr.io" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
registry() {  # registry PATH [CURL OPTIONS]: asks for a path of this repository; fails if there is none
  local path=$1; shift
  curl -sf -H "Authorization: Bearer $token" "$@" "https://ghcr.io/v2/sunilmehta-si/ai-devsecops-cicd/$path"
}
digest_of() {  # digest_of TAG
  registry "manifests/$1" -o /dev/null -D - \
    -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json" \
    | tr -d '\r' | sed -n 's/^docker-content-digest: //Ip'
}
is_signed() {  # is_signed DIGEST: whether cosign stored anything for it; Kyverno judges below whose signature it is
  # Cosign lists it under the tag sha256-HEX, sha256-HEX.sig in older versions, or in the registry's referrers.
  digest_of "${1/:/-}" > /dev/null || digest_of "${1/:/-}.sig" > /dev/null \
    || case "$(registry "referrers/$1")" in *'"digest"'*) ;; *) return 1 ;; esac
}
newest_signed() {  # prints the commit and the digest of its image
  local commit digest
  for commit in $(git log --first-parent --format=%H -n 50 origin/main); do
    digest=$(digest_of "$commit") || continue
    if is_signed "$digest"; then echo "$commit $digest"; return; fi
    echo "skipped $commit: its image is published but not signed" >&2
  done
  return 1
}
found=$(newest_signed) || fail "no image from the last 50 commits on main is published and signed"
signed="$repo:${found% *}" digest=${found#* }
echo "signed image: $signed@$digest"

apply_policy policies/kyverno/verify-image-signature.yaml
ok "Kyverno accepts the image validating policy"
k apply -f deploy/base/namespace.yaml
k -n ai-gateway create secret generic gateway-api-key --from-literal=value=made-up-for-this-cluster-only
for _ in $(seq 60); do
  out=$(python3 e2e/pods.py compliant --image "$repo:not-a-signed-tag" | k apply --dry-run=server -f - 2>&1) || break
  sleep 2
done
case "$out" in *verify-image-signature*) ;; *) fail "an image that cannot be verified was not refused by the signature policy: $out" ;; esac
ok "an image the signature policy cannot verify is refused"
# An init container is checked like the main one: signed, it starts; unsigned, the pod is refused. The two images
# differ, so the init container's is not verified on the main container's account.
python3 e2e/pods.py compliant --image "$repo:0.3.0" --init-image "$signed" | k apply --dry-run=server -f - > /dev/null \
  || fail "a pod whose init container runs a signed image was refused"
out=$(python3 e2e/pods.py compliant --image "$signed" --init-image "$repo:not-a-signed-tag" \
  | k apply --dry-run=server -f - 2>&1) && fail "an init container with an image that cannot be verified was admitted"
case "$out" in *verify-image-signature*) ;; *) fail "the unsigned init container was refused for another reason: $out" ;; esac
ok "init containers are held to the signature too: signed admitted, unsigned refused"

k kustomize deploy/base | sed "s#image: $repo:.*#image: $signed#" | k apply -f -
k -n ai-gateway rollout status deployment/llm-gateway --timeout=180s
running=$(k -n ai-gateway get pods -l app.kubernetes.io/name=llm-gateway -o jsonpath='{.items[0].spec.containers[0].image}')
[ "$running" = "$signed@$digest" ] || fail "the image was not pinned to the digest in the registry ($digest): $running"
ok "deploy/base runs the signed image, pinned to the digest that was verified ($running)"

# Debugging a running pod adds an ephemeral container to it through the pods/ephemeralcontainers subresource. A
# hardened one with a signed image is admitted; with an image that cannot be verified it is refused.
pod=$(k -n ai-gateway get pods -l app.kubernetes.io/name=llm-gateway -o jsonpath='{.items[0].metadata.name}')
debug() {  # debug IMAGE: asks, as a dry run, to add a debug container running IMAGE
  k -n ai-gateway get pod "$pod" -o json | python3 -c '
import json, sys
pod = json.load(sys.stdin)
first = pod["spec"]["containers"][0]
pod["spec"].setdefault("ephemeralContainers", []).append(
    {"name": "debugger", "image": sys.argv[1], "command": ["sleep", "60"], "securityContext": first["securityContext"]})
print(json.dumps(pod))' "$1" > "$RUNNER_TEMP/debug.json"
  k replace --raw "/api/v1/namespaces/ai-gateway/pods/$pod/ephemeralcontainers?dryRun=All" -f "$RUNNER_TEMP/debug.json" 2>&1
}
out=$(debug "$signed") || fail "a hardened debug container with the signed image was refused: $out"
out=$(debug "$repo:not-a-signed-tag") && fail "a debug container with an image that cannot be verified was admitted"
case "$out" in *verify-image-signature*) ;; *) fail "the unsigned debug container was refused for another reason: $out" ;; esac
ok "a debug container is held to the signature too: signed admitted, unsigned refused"

for ns in allowed stranger; do
  k create namespace "$ns"
  [ "$ns" = allowed ] && k label namespace allowed gateway-access=allowed
  k -n "$ns" run client --image="$signed" --restart=Never --command -- sleep infinity
done
k -n allowed wait --for=condition=Ready pod/client --timeout=120s
k -n stranger wait --for=condition=Ready pod/client --timeout=120s
ask() {  # ask NAMESPACE KEY: prints the status, or "unreachable"
  k -n "$1" exec client -- python -c '
import sys, urllib.error, urllib.request
req = urllib.request.Request("http://llm-gateway.ai-gateway/v1/chat/completions",
    data=b"{\"messages\": [{\"role\": \"user\", \"content\": \"ping\"}]}", headers={"Authorization": "Bearer " + sys.argv[1]})
try:
    print(urllib.request.urlopen(req, timeout=3).status)
except urllib.error.HTTPError as e:
    print(e.code)
except OSError:
    print("unreachable")' "$2"
}
# The network policy agent learns of new pods a moment after they start; being refused until then is right.
for _ in $(seq 15); do answer=$(ask allowed made-up-for-this-cluster-only); [ "$answer" = unreachable ] || break; done
[ "$answer" = 200 ] || fail "a client in an allowed namespace got: $answer"
[ "$(ask allowed wrong-key)" = 401 ] || fail "a wrong key is not refused"
ok "a namespace labelled gateway-access=allowed gets an answer with the key, and 401 without it"
[ "$(ask stranger made-up-for-this-cluster-only)" = unreachable ] || fail "the network policy lets any namespace in"
ok "any other namespace does not reach the gateway"
