#!/bin/sh
# Pure POSIX sh validator for Step 4.3 Kubernetes manifests, Helm v3 chart,
# and multi-stage Dockerfile (`builder` -> `runtime-prod` -> `runtime`).
#
# Zero Python dependency. Exits 0 cleanly whether or not `helm` or `kubectl`
# is installed on the host (running `helm lint` / `helm template` and
# `kubectl kustomize` automatically whenever those binaries are present).

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
DOCKERFILE="$REPO_ROOT/Dockerfile"
K8S_DIR="$REPO_ROOT/deploy/k8s"
HELM_DIR="$REPO_ROOT/deploy/helm/ibmi-runtime"
DEPLOY_README="$REPO_ROOT/deploy/README.md"

CHECKS=0

fail() {
    printf 'k8s_manifest_test: FAIL: %s\n' "$1" >&2
    exit 1
}

pass_check() {
    CHECKS=$((CHECKS + 1))
}

assert_grep() {
    pattern=$1
    file=$2
    msg=$3
    grep -qE -- "$pattern" "$file" || fail "$msg ($file)"
    pass_check
}

assert_not_grep() {
    pattern=$1
    file=$2
    msg=$3
    if grep -qE -- "$pattern" "$file"; then
        fail "$msg ($file)"
    fi
    pass_check
}

# ---- 1. Required files exist & are non-empty ----

K8S_FILES="
kustomization.yaml
namespace.yaml
serviceaccount.yaml
configmap.yaml
secret.example.yaml
deployment.yaml
service.yaml
nginx-configmap.yaml
nginx-deployment.yaml
nginx-service.yaml
nginx-hpa.yaml
nginx-pdb.yaml
ingress.yaml
hpa.yaml
pdb.yaml
networkpolicy.yaml
"

HELM_FILES="
Chart.yaml
values.yaml
.helmignore
templates/_helpers.tpl
templates/serviceaccount.yaml
templates/configmap.yaml
templates/deployment.yaml
templates/service.yaml
templates/nginx-configmap.yaml
templates/nginx-deployment.yaml
templates/nginx-service.yaml
templates/nginx-hpa.yaml
templates/nginx-pdb.yaml
templates/ingress.yaml
templates/hpa.yaml
templates/pdb.yaml
templates/networkpolicy.yaml
"

NGINX_COMPOSE_CONF="$REPO_ROOT/deploy/nginx/nginx.conf"
DOCKERFILE_DB="$REPO_ROOT/Dockerfile.db"
DOCKERFILE_NGINX="$REPO_ROOT/Dockerfile.nginx"
GHCR_COMPOSE="$REPO_ROOT/deploy/compose.ghcr.yml"
GHCR_WORKFLOW="$REPO_ROOT/.github/workflows/build-and-push.yml"

[ -s "$DOCKERFILE" ] || fail "missing or empty Dockerfile"
[ -s "$DOCKERFILE_DB" ] || fail "missing or empty Dockerfile.db"
[ -s "$DOCKERFILE_NGINX" ] || fail "missing or empty Dockerfile.nginx"
[ -s "$GHCR_COMPOSE" ] || fail "missing or empty deploy/compose.ghcr.yml"
[ -s "$GHCR_WORKFLOW" ] || fail "missing or empty .github/workflows/build-and-push.yml"
[ -s "$DEPLOY_README" ] || fail "missing or empty deploy/README.md"
[ -s "$NGINX_COMPOSE_CONF" ] || fail "missing or empty deploy/nginx/nginx.conf"
pass_check

for f in $K8S_FILES; do
    [ -s "$K8S_DIR/$f" ] || fail "missing or empty K8s manifest: deploy/k8s/$f"
    pass_check
done

for f in $HELM_FILES; do
    [ -s "$HELM_DIR/$f" ] || fail "missing or empty Helm file: deploy/helm/ibmi-runtime/$f"
    pass_check
done

# ---- 2. Credential hygiene (zero hardcoded real secrets) ----

assert_grep 'CHANGE_ME' "$K8S_DIR/secret.example.yaml" \
    "secret.example.yaml must contain explicit placeholder value (CHANGE_ME)"
assert_not_grep '^[[:space:]]*-[[:space:]]+secret\.example\.yaml' "$K8S_DIR/kustomization.yaml" \
    "kustomization.yaml must NOT include secret.example.yaml in applied resources"

# Ensure no deploy file (other than secret.example.yaml and docs) embeds password=.
for f in $K8S_FILES; do
    if [ "$f" = "secret.example.yaml" ]; then
        continue
    fi
    assert_not_grep 'password=' "$K8S_DIR/$f" \
        "hardcoded password= found in deploy/k8s/$f"
done

for f in $HELM_FILES; do
    assert_not_grep 'password=' "$HELM_DIR/$f" \
        "hardcoded password= found in deploy/helm/ibmi-runtime/$f"
    assert_not_grep 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' "$HELM_DIR/$f" \
        "private key material found in deploy/helm/ibmi-runtime/$f"
done

for f in $K8S_FILES; do
    assert_not_grep 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' "$K8S_DIR/$f" \
        "private key material found in deploy/k8s/$f"
done

# ---- 3. Dockerfile multi-stage contract (builder -> runtime-prod -> runtime) ----

BUILDER_LINE=$(grep -nE '^FROM[[:space:]].*[[:space:]]AS[[:space:]]+builder$' "$DOCKERFILE" | head -n 1 | cut -d: -f1)
PROD_LINE=$(grep -nE '^FROM[[:space:]].*[[:space:]]AS[[:space:]]+runtime-prod$' "$DOCKERFILE" | head -n 1 | cut -d: -f1)
RUNTIME_LINE=$(grep -nE '^FROM[[:space:]]+runtime-prod[[:space:]]+AS[[:space:]]+runtime$' "$DOCKERFILE" | head -n 1 | cut -d: -f1)

[ -n "$BUILDER_LINE" ] || fail "Dockerfile missing 'FROM ... AS builder'"
[ -n "$PROD_LINE" ] || fail "Dockerfile missing 'FROM ... AS runtime-prod'"
[ -n "$RUNTIME_LINE" ] || fail "Dockerfile missing 'FROM runtime-prod AS runtime'"
[ "$BUILDER_LINE" -lt "$PROD_LINE" ] || fail "Dockerfile builder stage must precede runtime-prod"
[ "$PROD_LINE" -lt "$RUNTIME_LINE" ] || fail "Dockerfile runtime-prod stage must precede final default runtime stage"
pass_check

PROD_END=$((RUNTIME_LINE - 1))
PROD_STAGE=$(sed -n "${PROD_LINE},${PROD_END}p" "$DOCKERFILE")
RUNTIME_STAGE=$(sed -n "${RUNTIME_LINE},\$p" "$DOCKERFILE")

# runtime-prod must install libpq5, run as non-root ibmi (10001), and contain NO gcc/libc6-dev/ibmic.
printf '%s\n' "$PROD_STAGE" | grep -q 'libpq5' \
    || fail "Dockerfile runtime-prod missing libpq5"
printf '%s\n' "$PROD_STAGE" | grep -qE -- '-u 10001' \
    || fail "Dockerfile runtime-prod missing uid 10001"
printf '%s\n' "$PROD_STAGE" | grep -qE '^USER[[:space:]]+ibmi$' \
    || fail "Dockerfile runtime-prod missing USER ibmi"
printf '%s\n' "$PROD_STAGE" | grep -q '/usr/local/bin/ibmilib' \
    || fail "Dockerfile runtime-prod missing ibmilib"
printf '%s\n' "$PROD_STAGE" | grep -q '/usr/local/bin/ibmitermd' \
    || fail "Dockerfile runtime-prod missing ibmitermd"
printf '%s\n' "$PROD_STAGE" | grep -q '/usr/local/bin/ppcrun' \
    || fail "Dockerfile runtime-prod missing ppcrun"
printf '%s\n' "$PROD_STAGE" | grep -q '/usr/local/share/ibmi/acs5250.html' \
    || fail "Dockerfile runtime-prod missing acs5250.html"
printf '%s\n' "$PROD_STAGE" | grep -qE '^EXPOSE[[:space:]]+2323 5250 8080$' \
    || fail "Dockerfile runtime-prod missing EXPOSE 2323 5250 8080"
printf '%s\n' "$PROD_STAGE" | grep -qE '^HEALTHCHECK ' \
    || fail "Dockerfile runtime-prod missing HEALTHCHECK"
printf '%s\n' "$PROD_STAGE" | grep -qE '^CMD \[.*ibmitermd' \
    || fail "Dockerfile runtime-prod missing ibmitermd CMD"
# Strip comments before checking that runtime-prod never installs gcc/libc6-dev/ibmic.
PROD_NOCOMMENTS=$(printf '%s\n' "$PROD_STAGE" | grep -vE '^[[:space:]]*#')
if printf '%s\n' "$PROD_NOCOMMENTS" | grep -qE '(^|[[:space:]/])(gcc|libc6-dev|ibmic)([[:space:]]|$)'; then
    fail "Dockerfile runtime-prod must NOT contain gcc, libc6-dev, or ibmic"
fi
pass_check

# runtime stage must layer gcc, libc6-dev, ibmic, headers, and return to USER ibmi.
printf '%s\n' "$RUNTIME_STAGE" | grep -q 'gcc' \
    || fail "Dockerfile runtime stage missing gcc"
printf '%s\n' "$RUNTIME_STAGE" | grep -q 'libc6-dev' \
    || fail "Dockerfile runtime stage missing libc6-dev"
printf '%s\n' "$RUNTIME_STAGE" | grep -q '/usr/local/bin/ibmic' \
    || fail "Dockerfile runtime stage missing ibmic"
printf '%s\n' "$RUNTIME_STAGE" | grep -q 'ibmi_ile_rt.h' \
    || fail "Dockerfile runtime stage missing ibmi_ile_rt.h"
printf '%s\n' "$RUNTIME_STAGE" | grep -q 'ibmi_rpc.h' \
    || fail "Dockerfile runtime stage missing ibmi_rpc.h"
LAST_USER=$(printf '%s\n' "$RUNTIME_STAGE" | grep -E '^USER[[:space:]]+' | tail -n 1)
[ "$LAST_USER" = "USER ibmi" ] \
    || fail "Dockerfile runtime stage must finish with 'USER ibmi' (got: $LAST_USER)"
pass_check

# ---- 4. Kustomize manifest invariants (deploy/k8s/) ----

assert_grep '^apiVersion:[[:space:]]+kustomize\.config\.k8s\.io/v1beta1$' "$K8S_DIR/kustomization.yaml" \
    "kustomization.yaml missing apiVersion"
for res in namespace.yaml serviceaccount.yaml configmap.yaml deployment.yaml service.yaml ingress.yaml hpa.yaml pdb.yaml networkpolicy.yaml; do
    assert_grep "^[[:space:]]*-[[:space:]]+${res}$" "$K8S_DIR/kustomization.yaml" \
        "kustomization.yaml missing resource $res"
done

assert_grep 'pod-security\.kubernetes\.io/enforce:[[:space:]]+restricted' "$K8S_DIR/namespace.yaml" \
    "namespace.yaml missing restricted Pod Security enforcement"
assert_grep '^automountServiceAccountToken:[[:space:]]+false$' "$K8S_DIR/serviceaccount.yaml" \
    "serviceaccount.yaml missing automountServiceAccountToken: false"

for key in IBMI_PG_SCHEMA IBMI_LIBL IBMI_USER IBMI_CURLIB; do
    assert_grep "^[[:space:]]+${key}:" "$K8S_DIR/configmap.yaml" \
        "configmap.yaml missing key $key"
done

DEP="$K8S_DIR/deployment.yaml"
assert_grep '^[[:space:]]+replicas:[[:space:]]+3$' "$DEP" "deployment.yaml missing replicas: 3"
assert_grep 'type:[[:space:]]+RollingUpdate' "$DEP" "deployment.yaml missing RollingUpdate strategy"
assert_grep 'maxUnavailable:[[:space:]]+0' "$DEP" "deployment.yaml missing maxUnavailable: 0"
assert_grep 'maxSurge:[[:space:]]+1' "$DEP" "deployment.yaml missing maxSurge: 1"
assert_grep 'automountServiceAccountToken:[[:space:]]+false' "$DEP" "deployment.yaml missing automountServiceAccountToken: false"
assert_grep 'runAsNonRoot:[[:space:]]+true' "$DEP" "deployment.yaml missing runAsNonRoot: true"
assert_grep 'runAsUser:[[:space:]]+10001' "$DEP" "deployment.yaml missing runAsUser: 10001"
assert_grep 'runAsGroup:[[:space:]]+10001' "$DEP" "deployment.yaml missing runAsGroup: 10001"
assert_grep 'fsGroup:[[:space:]]+10001' "$DEP" "deployment.yaml missing fsGroup: 10001"
assert_grep 'readOnlyRootFilesystem:[[:space:]]+true' "$DEP" "deployment.yaml missing readOnlyRootFilesystem: true"
assert_grep 'allowPrivilegeEscalation:[[:space:]]+false' "$DEP" "deployment.yaml missing allowPrivilegeEscalation: false"
assert_grep '^[[:space:]]+-[[:space:]]+ALL$' "$DEP" "deployment.yaml missing capabilities drop ALL"
assert_grep 'type:[[:space:]]+RuntimeDefault' "$DEP" "deployment.yaml missing seccompProfile RuntimeDefault"
assert_grep 'mountPath:[[:space:]]+/tmp$' "$DEP" "deployment.yaml missing /tmp emptyDir mount"
assert_grep 'sizeLimit:[[:space:]]+64Mi$' "$DEP" "deployment.yaml missing 64Mi sizeLimit"
assert_grep 'mountPath:[[:space:]]+/opt/ibmi/work$' "$DEP" "deployment.yaml missing /opt/ibmi/work emptyDir mount"
assert_grep 'sizeLimit:[[:space:]]+128Mi$' "$DEP" "deployment.yaml missing 128Mi sizeLimit"
assert_grep 'mountPath:[[:space:]]+/opt/ibmi/objects$' "$DEP" "deployment.yaml missing /opt/ibmi/objects mount"
assert_grep 'readOnly:[[:space:]]+true$' "$DEP" "deployment.yaml missing readOnly: true on objects mount"
assert_grep 'startupProbe:' "$DEP" "deployment.yaml missing startupProbe"
assert_grep 'livenessProbe:' "$DEP" "deployment.yaml missing livenessProbe"
assert_grep 'readinessProbe:' "$DEP" "deployment.yaml missing readinessProbe"
assert_grep 'path:[[:space:]]+/healthz$' "$DEP" "deployment.yaml missing /healthz probe path"
assert_grep 'path:[[:space:]]+/readyz$' "$DEP" "deployment.yaml missing /readyz probe path"
assert_grep 'cpu:[[:space:]]+50m$' "$DEP" "deployment.yaml missing cpu request 50m"
assert_grep 'memory:[[:space:]]+32Mi$' "$DEP" "deployment.yaml missing memory request 32Mi"
assert_grep 'cpu:[[:space:]]+500m$' "$DEP" "deployment.yaml missing cpu limit 500m"
assert_grep 'memory:[[:space:]]+256Mi$' "$DEP" "deployment.yaml missing memory limit 256Mi"
assert_grep 'topologySpreadConstraints:' "$DEP" "deployment.yaml missing topologySpreadConstraints"
assert_grep 'podAntiAffinity:' "$DEP" "deployment.yaml missing podAntiAffinity"
assert_grep 'prometheus\.io/scrape:[[:space:]]+"true"' "$DEP" "deployment.yaml missing prometheus.io/scrape annotation"
assert_grep 'prometheus\.io/port:[[:space:]]+"8080"' "$DEP" "deployment.yaml missing prometheus.io/port annotation"
assert_grep 'prometheus\.io/path:[[:space:]]+"/metrics"' "$DEP" "deployment.yaml missing prometheus.io/path annotation"
assert_grep 'name:[[:space:]]+IBMI_PG_CONNINFO$' "$DEP" "deployment.yaml missing IBMI_PG_CONNINFO env"
assert_grep 'secretKeyRef:' "$DEP" "deployment.yaml missing secretKeyRef for IBMI_PG_CONNINFO"
assert_grep '/usr/local/bin/ibmitermd' "$DEP" "deployment.yaml must set explicit command /usr/local/bin/ibmitermd when overriding args"
assert_grep '/usr/local/bin/ibmitermd' "$HELM_DIR/templates/deployment.yaml" "Helm deployment.yaml must set explicit command /usr/local/bin/ibmitermd when overriding args"

SVC="$K8S_DIR/service.yaml"
assert_grep 'type:[[:space:]]+ClusterIP$' "$SVC" "service.yaml missing type: ClusterIP"
for p in 8080 5250 2323; do
    assert_grep "port:[[:space:]]+${p}$" "$SVC" "service.yaml missing port $p"
done

ING="$K8S_DIR/ingress.yaml"
assert_grep '^apiVersion:[[:space:]]+networking\.k8s\.io/v1$' "$ING" "ingress.yaml missing networking.k8s.io/v1"
assert_grep '^[[:space:]]+tls:$' "$ING" "ingress.yaml missing tls block"
assert_grep 'path:[[:space:]]+/$' "$ING" "ingress.yaml missing / route"
assert_grep 'path:[[:space:]]+/ws$' "$ING" "ingress.yaml missing /ws route"
assert_grep 'path:[[:space:]]+/api$' "$ING" "ingress.yaml missing /api route"
assert_grep 'name:[[:space:]]+ibmi-nginx$' "$ING" "ingress.yaml must route through ibmi-nginx gateway service"
assert_grep 'number:[[:space:]]+8080$' "$ING" "ingress.yaml missing backend port 8080"
assert_not_grep 'path:[[:space:]]+/metrics' "$ING" "ingress.yaml must NOT expose /metrics externally"

# Independent Nginx edge gateway invariants (Compose + K8s)
assert_grep 'server_tokens[[:space:]]+off;' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing server_tokens off"
assert_grep 'client_header_timeout' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing Slowloris client_header_timeout"
assert_grep 'limit_req_zone' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing API rate limit zone"
assert_grep 'location = /nginx-healthz' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing /nginx-healthz probe"
assert_grep 'metrics\|healthz' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing external block for /metrics|/healthz"
assert_grep 'location = /ws' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing /ws WebSocket route"
assert_grep 'stream \{' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing TCP stream proxy block"
assert_grep 'resolver[[:space:]]+127\.0\.0\.11' "$NGINX_COMPOSE_CONF" "deploy/nginx/nginx.conf missing Docker DNS resolver for multi-replica scaling"

NDEP="$K8S_DIR/nginx-deployment.yaml"
assert_grep 'name:[[:space:]]+ibmi-nginx$' "$NDEP" "nginx-deployment.yaml missing ibmi-nginx name"
assert_grep 'nginxinc/nginx-unprivileged:' "$NDEP" "nginx-deployment.yaml must use unprivileged nginx image"
assert_grep 'runAsNonRoot:[[:space:]]+true' "$NDEP" "nginx-deployment.yaml missing runAsNonRoot: true"
assert_grep 'readOnlyRootFilesystem:[[:space:]]+true' "$NDEP" "nginx-deployment.yaml missing readOnlyRootFilesystem: true"
assert_grep 'allowPrivilegeEscalation:[[:space:]]+false' "$NDEP" "nginx-deployment.yaml missing allowPrivilegeEscalation: false"
assert_grep 'path:[[:space:]]+/nginx-healthz$' "$NDEP" "nginx-deployment.yaml missing /nginx-healthz probe"

NHPA="$K8S_DIR/nginx-hpa.yaml"
assert_grep '^apiVersion:[[:space:]]+autoscaling/v2$' "$NHPA" "nginx-hpa.yaml missing autoscaling/v2"
assert_grep 'name:[[:space:]]+ibmi-nginx$' "$NHPA" "nginx-hpa.yaml must target ibmi-nginx independently"
assert_grep 'minReplicas:[[:space:]]+2$' "$NHPA" "nginx-hpa.yaml missing minReplicas: 2"
assert_grep 'maxReplicas:[[:space:]]+10$' "$NHPA" "nginx-hpa.yaml missing maxReplicas: 10"

NCM="$K8S_DIR/nginx-configmap.yaml"
assert_grep 'server_tokens[[:space:]]+off;' "$NCM" "nginx-configmap.yaml missing server_tokens off"
assert_grep 'least_conn;' "$NCM" "nginx-configmap.yaml missing least_conn load balancing"
assert_grep 'server ibmi-runtime:8080;' "$NCM" "nginx-configmap.yaml missing ibmi-runtime:8080 upstream"
assert_grep 'server ibmi-runtime:5250;' "$NCM" "nginx-configmap.yaml missing ibmi-runtime:5250 stream upstream"
assert_grep 'server ibmi-runtime:2323;' "$NCM" "nginx-configmap.yaml missing ibmi-runtime:2323 stream upstream"

NSVC="$K8S_DIR/nginx-service.yaml"
assert_grep 'name:[[:space:]]+ibmi-nginx$' "$NSVC" "nginx-service.yaml missing ibmi-nginx name"
for p in 8080 5250 2323; do
    assert_grep "port:[[:space:]]+${p}$" "$NSVC" "nginx-service.yaml missing port $p"
done

HPA="$K8S_DIR/hpa.yaml"
assert_grep '^apiVersion:[[:space:]]+autoscaling/v2$' "$HPA" "hpa.yaml missing autoscaling/v2"
assert_grep 'minReplicas:[[:space:]]+3$' "$HPA" "hpa.yaml missing minReplicas: 3"
assert_grep 'maxReplicas:[[:space:]]+20$' "$HPA" "hpa.yaml missing maxReplicas: 20"
assert_grep 'averageUtilization:[[:space:]]+70$' "$HPA" "hpa.yaml missing CPU 70% target"
assert_grep 'averageUtilization:[[:space:]]+80$' "$HPA" "hpa.yaml missing memory 80% target"

PDB="$K8S_DIR/pdb.yaml"
assert_grep '^apiVersion:[[:space:]]+policy/v1$' "$PDB" "pdb.yaml missing policy/v1"
assert_grep 'minAvailable:[[:space:]]+2$' "$PDB" "pdb.yaml missing minAvailable: 2"

NP="$K8S_DIR/networkpolicy.yaml"
assert_grep '^apiVersion:[[:space:]]+networking\.k8s\.io/v1$' "$NP" "networkpolicy.yaml missing networking.k8s.io/v1"
for p in 8080 5250 2323 53 5432; do
    assert_grep "port:[[:space:]]+${p}$" "$NP" "networkpolicy.yaml missing port $p"
done
assert_grep 'protocol:[[:space:]]+UDP$' "$NP" "networkpolicy.yaml missing UDP DNS egress"
assert_grep 'protocol:[[:space:]]+TCP$' "$NP" "networkpolicy.yaml missing TCP rules"

# ---- 5. Helm v3 chart invariants (deploy/helm/ibmi-runtime/) ----

assert_grep '^apiVersion:[[:space:]]+v2$' "$HELM_DIR/Chart.yaml" "Chart.yaml missing apiVersion: v2"
assert_grep '^name:[[:space:]]+ibmi-runtime$' "$HELM_DIR/Chart.yaml" "Chart.yaml missing name: ibmi-runtime"
assert_grep '^type:[[:space:]]+application$' "$HELM_DIR/Chart.yaml" "Chart.yaml missing type: application"

VAL="$HELM_DIR/values.yaml"
assert_grep '^replicaCount:[[:space:]]+3$' "$VAL" "values.yaml missing replicaCount: 3"
assert_grep 'existingSecret:' "$VAL" "values.yaml missing postgresql.existingSecret"
assert_grep 'schema:' "$VAL" "values.yaml missing postgresql.schema"
assert_grep 'objectsExistingClaim:' "$VAL" "values.yaml missing persistence.objectsExistingClaim"
assert_grep 'scrapeAnnotations:[[:space:]]+true$' "$VAL" "values.yaml missing metrics.scrapeAnnotations"
assert_grep 'runAsNonRoot:[[:space:]]+true$' "$VAL" "values.yaml missing runAsNonRoot: true"
assert_grep 'readOnlyRootFilesystem:[[:space:]]+true$' "$VAL" "values.yaml missing readOnlyRootFilesystem: true"
assert_grep 'allowPrivilegeEscalation:[[:space:]]+false$' "$VAL" "values.yaml missing allowPrivilegeEscalation: false"
assert_grep 'type:[[:space:]]+RuntimeDefault$' "$VAL" "values.yaml missing seccompProfile RuntimeDefault"
assert_grep 'path:[[:space:]]+/healthz$' "$VAL" "values.yaml missing /healthz probe"
assert_grep 'path:[[:space:]]+/readyz$' "$VAL" "values.yaml missing /readyz probe"
assert_grep 'path:[[:space:]]+/$' "$VAL" "values.yaml missing ingress / path"
assert_grep 'path:[[:space:]]+/ws$' "$VAL" "values.yaml missing ingress /ws path"
assert_grep 'path:[[:space:]]+/api$' "$VAL" "values.yaml missing ingress /api path"
assert_not_grep 'path:[[:space:]]+/metrics' "$VAL" "values.yaml must NOT expose /metrics via ingress"
assert_grep 'minReplicas:[[:space:]]+3$' "$VAL" "values.yaml missing autoscaling.minReplicas: 3"
assert_grep 'maxReplicas:[[:space:]]+20$' "$VAL" "values.yaml missing autoscaling.maxReplicas: 20"
assert_grep 'minAvailable:[[:space:]]+2$' "$VAL" "values.yaml missing pdb.minAvailable: 2"

assert_grep '^kind:[[:space:]]+ServiceAccount$' "$HELM_DIR/templates/serviceaccount.yaml" "Helm serviceaccount.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+ConfigMap$' "$HELM_DIR/templates/configmap.yaml" "Helm configmap.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+Deployment$' "$HELM_DIR/templates/deployment.yaml" "Helm deployment.yaml kind mismatch"
assert_grep 'checksum/config:' "$HELM_DIR/templates/deployment.yaml" "Helm deployment.yaml missing checksum/config"
assert_grep 'secretKeyRef:' "$HELM_DIR/templates/deployment.yaml" "Helm deployment.yaml missing secretKeyRef"
assert_grep 'persistentVolumeClaim:' "$HELM_DIR/templates/deployment.yaml" "Helm deployment.yaml missing optional PVC support"
assert_grep '^kind:[[:space:]]+Service$' "$HELM_DIR/templates/service.yaml" "Helm service.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+Ingress$' "$HELM_DIR/templates/ingress.yaml" "Helm ingress.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+HorizontalPodAutoscaler$' "$HELM_DIR/templates/hpa.yaml" "Helm hpa.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+PodDisruptionBudget$' "$HELM_DIR/templates/pdb.yaml" "Helm pdb.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+NetworkPolicy$' "$HELM_DIR/templates/networkpolicy.yaml" "Helm networkpolicy.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+ConfigMap$' "$HELM_DIR/templates/nginx-configmap.yaml" "Helm nginx-configmap.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+Deployment$' "$HELM_DIR/templates/nginx-deployment.yaml" "Helm nginx-deployment.yaml kind mismatch"
assert_grep 'checksum/nginx-config:' "$HELM_DIR/templates/nginx-deployment.yaml" "Helm nginx-deployment.yaml missing checksum/nginx-config"
assert_grep '^kind:[[:space:]]+Service$' "$HELM_DIR/templates/nginx-service.yaml" "Helm nginx-service.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+HorizontalPodAutoscaler$' "$HELM_DIR/templates/nginx-hpa.yaml" "Helm nginx-hpa.yaml kind mismatch"
assert_grep '^kind:[[:space:]]+PodDisruptionBudget$' "$HELM_DIR/templates/nginx-pdb.yaml" "Helm nginx-pdb.yaml kind mismatch"
assert_grep '^nginx:$' "$VAL" "Helm values.yaml missing independent nginx section"

# Verify balanced Go template delimiters {{ / }} in every Helm template.
for tpl in "$HELM_DIR"/templates/*; do
    OPENS=$(grep -o '{{' "$tpl" | wc -l | tr -d ' ')
    CLOSES=$(grep -o '}}' "$tpl" | wc -l | tr -d ' ')
    [ "$OPENS" = "$CLOSES" ] \
        || fail "unbalanced template braces in $tpl (open=$OPENS close=$CLOSES)"
    pass_check
done

# ---- 6. Optional CLI validation (helm / kubectl) ----

HELM_STATUS="skipped (helm not installed)"
if command -v helm >/dev/null 2>&1; then
    helm lint "$HELM_DIR" >/dev/null || fail "helm lint failed on $HELM_DIR"
    HELM_OUT=$(helm template ibmi-runtime "$HELM_DIR") \
        || fail "helm template failed on $HELM_DIR"
    printf '%s\n' "$HELM_OUT" | grep -q 'kind: Deployment' \
        || fail "helm template missing rendered Deployment"
    printf '%s\n' "$HELM_OUT" | grep -q 'kind: NetworkPolicy' \
        || fail "helm template missing rendered NetworkPolicy"
    HELM_STATUS="passed (helm lint + helm template)"
    pass_check
fi

KUBECTL_STATUS="skipped (kubectl not installed)"
if command -v kubectl >/dev/null 2>&1; then
    KUST_OUT=$(kubectl kustomize "$K8S_DIR") \
        || fail "kubectl kustomize failed on $K8S_DIR"
    printf '%s\n' "$KUST_OUT" | grep -q 'kind: Deployment' \
        || fail "kubectl kustomize missing rendered Deployment"
    printf '%s\n' "$KUST_OUT" | grep -q 'kind: NetworkPolicy' \
        || fail "kubectl kustomize missing rendered NetworkPolicy"
    KUBECTL_STATUS="passed (kubectl kustomize)"
    pass_check
fi

# Validate GHCR Dockerfiles, workflow, and pull-only Compose file.
assert_grep '^FROM postgres:18-alpine' "$DOCKERFILE_DB" "Dockerfile.db must base on postgres:18-alpine"
assert_grep 'init-pg\.sql /docker-entrypoint-initdb\.d/01-init\.sql' "$DOCKERFILE_DB" "Dockerfile.db must bake init-pg.sql"
assert_grep '^FROM nginxinc/nginx-unprivileged:1\.27-alpine' "$DOCKERFILE_NGINX" "Dockerfile.nginx must base on unprivileged nginx"
assert_grep 'RUN nginx -t' "$DOCKERFILE_NGINX" "Dockerfile.nginx must run offline nginx -t syntax check"
assert_grep 'ghcr\.io/kraudy/ilerun' "$GHCR_WORKFLOW" "build-and-push.yml missing ilerun GHCR image"
assert_grep 'ghcr\.io/kraudy/ilerun-nginx' "$GHCR_WORKFLOW" "build-and-push.yml missing ilerun-nginx GHCR image"
assert_grep 'ghcr\.io/kraudy/ilerun-db' "$GHCR_WORKFLOW" "build-and-push.yml missing ilerun-db GHCR image"
assert_grep 'target: runtime-prod' "$GHCR_WORKFLOW" "build-and-push.yml missing runtime-prod target"
assert_grep 'pull_policy: missing' "$GHCR_COMPOSE" "deploy/compose.ghcr.yml missing pull_policy: missing"
assert_grep 'DB_APP_USER:-ibmi_app' "$GHCR_COMPOSE" "deploy/compose.ghcr.yml must connect as least-privilege DB_APP_USER (not superuser)"
assert_grep 'IBMI_API_TOKEN:' "$GHCR_COMPOSE" "deploy/compose.ghcr.yml must wire IBMI_API_TOKEN"
assert_grep '127\.0\.0\.1:\$\{IBMI_HTTP_PORT:-8080\}:8080' "$GHCR_COMPOSE" "deploy/compose.ghcr.yml must bind HTTP port to 127.0.0.1"
assert_not_grep 'user=\$\{DB_USER' "$GHCR_COMPOSE" "deploy/compose.ghcr.yml must NOT pass bootstrap superuser DB_USER in IBMI_PG_CONNINFO"
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    docker compose -f "$GHCR_COMPOSE" config >/dev/null \
        || fail "docker compose config failed for deploy/compose.ghcr.yml"
    pass_check
fi

printf 'k8s_manifest_test: PASS (%s static checks; helm=%s; kubectl=%s)\n' \
    "$CHECKS" "$HELM_STATUS" "$KUBECTL_STATUS"
