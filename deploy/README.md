# Kubernetes & Helm Production Deployment (`ibmi-runtime`)

Production orchestration manifests for running the stateless IBM i ILE runtime
(`ibmitermd` + `libibmi` + `ppcrun`) on Kubernetes backed by an external
PostgreSQL database.

## Container Image Targets (`runtime-prod` vs `runtime`)

The root [`Dockerfile`](../Dockerfile) defines a three-stage build (`builder` ->
`runtime-prod` -> `runtime`):

| Target | Command | Contents | Intended Use |
| :--- | :--- | :--- | :--- |
| `runtime-prod` | `docker build --target runtime-prod -t ghcr.io/kraudy/ilerun:prod .` | `debian:trixie-slim` + `libpq5` + stripped `ibmilib`, `ibmitermd`, `ppcrun` + `acs5250.html` (**no `gcc`**, **no `libc6-dev`**, **no headers**) | Production Kubernetes pods (minimal attack surface & image size) |
| `runtime` (default) | `docker build -t ghcr.io/kraudy/ilerun:latest .` or `docker compose up --build` | `runtime-prod` + `gcc`, `libc6-dev`, `ibmic`, `/usr/local/include/ibmi/*.h` | Local dev / CI / in-container `CRTBND*` & `CRTSQLRPGI` compilation |

Both Kustomize and Helm default to the `prod` (`runtime-prod`) image tag.

## Prerequisites: External PostgreSQL & Secret

1. Initialize the IBM i schemas and `_ibmi_meta` catalog in your PostgreSQL
   instance using [`init-pg.sql`](../init-pg.sql).
2. Load `.savf` physical files into the target schema via `ibmilib pgload`:
   ```sh
   ibmilib pgload "$IBMI_PG_CONNINFO" company /opt/ibmi/objects/company_system/COMPANY_SYS.savf
   ```
3. Provision the `ibmi-runtime-pg` Secret **out-of-band** (External Secrets
   Operator, Sealed Secrets, Vault CSI, or `kubectl create secret`). **Never**
   commit real credentials to Git; see [`deploy/k8s/secret.example.yaml`](k8s/secret.example.yaml)
   for the expected key (`IBMI_PG_CONNINFO`):
   ```sh
   kubectl create namespace ibmi-runtime
   kubectl -n ibmi-runtime create secret generic ibmi-runtime-pg \
     --from-literal='IBMI_PG_CONNINFO=host=pg.internal port=5432 dbname=ibmi user=ibmi_app password=<secret> sslmode=require' \
     --from-literal="IBMI_API_TOKEN=$(openssl rand -hex 24)"
   ```

## Option 1: Kustomize (`deploy/k8s/`)

Preview the rendered manifests:

```sh
kubectl kustomize deploy/k8s
```

Apply to the cluster (after provisioning `ibmi-runtime-pg` and TLS secret
`ibmi-runtime-tls`):

```sh
kubectl apply -k deploy/k8s
```

To mount pre-packaged `.savf` / `.pgm.so` object libraries from a shared PVC
(`ReadOnlyMany` / `ReadWriteMany`), patch the `objects` volume in your
environment Kustomize overlay to reference a `persistentVolumeClaim` with
`readOnly: true`.

## Option 2: Helm v3 (`deploy/helm/ibmi-runtime/`)

Lint and render locally:

```sh
helm lint deploy/helm/ibmi-runtime
helm template ibmi-runtime deploy/helm/ibmi-runtime
```

Install or upgrade with your external PostgreSQL Secret and optional objects PVC:

```sh
helm upgrade --install ibmi-runtime deploy/helm/ibmi-runtime \
  --namespace ibmi-runtime --create-namespace \
  --set postgresql.existingSecret=ibmi-runtime-pg \
  --set postgresql.schema=company \
  --set persistence.objectsExistingClaim=ibmi-objects-ro \
  --set ingress.hosts[0].host=ibmi.corp.example.com \
  --set ingress.tls[0].hosts[0]=ibmi.corp.example.com
```

## Independent Nginx Edge Gateway (`ibmi-nginx`)

Both **Docker Compose** (`docker-compose.yml` + `deploy/nginx/nginx.conf`) and
**Kubernetes / Helm** (`ibmi-nginx` Deployment + Service + HPA + PDB + NetworkPolicy)
run an independent, unprivileged Nginx edge tier (`nginxinc/nginx-unprivileged:1.27-alpine`,
UID `101`, `readOnlyRootFilesystem: true`, `cap_drop: ALL`) in front of `ibmi-runtime`:

- **Independent scaling**:
  - Docker Compose: `docker compose up -d --scale ibmi-runtime=3` (Nginx dynamically
    resolves replicas via Docker DNS `127.0.0.11`).
  - Kubernetes / Helm: `ibmi-nginx` scales on its own HPA (`2..10`) independently of
    `ibmi-runtime`'s HPA (`3..20`), balancing HTTP/WebSocket (`/`, `/ws`, `/api/`)
    and raw TCP 5250 streams (`:5250` NDJSON, `:2323` TN5250) with `least_conn`.
- **Edge hardening**: Slowloris timeouts (`client_header_timeout` / `client_body_timeout`),
  per-IP API rate limiting (`30r/s`, burst `40`), security headers, WebSocket `3600s`
  timeouts, and external blocking (`404`) of `/metrics`, `/healthz`, and `/readyz`.
  Toggle off in Helm with `--set nginx.enabled=false` if you only want cluster Ingress.

## Security, Probes & Observability

- **Pod Security (`restricted`)**: `runAsNonRoot: true`, UID/GID `10001`,
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`,
  `automountServiceAccountToken: false`.
- **Writable Scratch**: bounded `emptyDir` mounts at `/tmp` (`64Mi`) and
  `/opt/ibmi/work` (`128Mi`).
- **Probes (port `8080`)**: `startupProbe` & `livenessProbe` hit `/healthz`;
  `readinessProbe` hits `/readyz` (verifies PostgreSQL connectivity).
- **Ingress vs Metrics**: Ingress exposes **only** `/` (ACS web UI), `/ws`
  (WebSocket 5250), and `/api` (HTTP JSON RPC). `/metrics`, `/healthz`, and
  `/readyz` stay cluster-internal; Prometheus scrapes `:8080/metrics` via pod
  annotations.
- **Traffic Policy**: `NetworkPolicy` restricts ingress to TCP `8080`/`5250`/`2323`
  and egress to DNS (`53` UDP/TCP) and PostgreSQL (`5432` TCP).
- **Availability**: 3 replicas, zero-downtime `RollingUpdate` (`maxUnavailable: 0`),
  `PodDisruptionBudget` (`minAvailable: 2`), `HorizontalPodAutoscaler` (`3..20`),
  zone/node topology spread, and pod anti-affinity.

## Validation

Run the zero-Python POSIX `sh` manifest & Dockerfile validator:

```sh
sh c/tests/k8s_manifest_test.sh
```
