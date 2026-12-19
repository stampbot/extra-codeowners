# Extra CODEOWNERS Helm chart

This chart deploys the self-hosted Extra CODEOWNERS GitHub App service. The
release workflow publishes it as an OCI chart at
`oci://ghcr.io/stampbot/charts/extra-codeowners`.

Use the [latest stable release](https://github.com/stampbot/extra-codeowners/releases/latest)
for production. Use the chart and image from the same release.

You can [require the check directly](https://extra-codeowners.readthedocs.io/en/latest/how-to/prepare-repository-rules/)
if each PR has its own head commit, or configure a
[one-at-a-time merge queue](https://extra-codeowners.readthedocs.io/en/latest/how-to/test-merge-queue/)
to check a separate candidate for each PR. For a queue, use the documented
`extraEnv` settings to enable candidate checks for one repository.

Read the
[deployment guide](https://extra-codeowners.readthedocs.io/en/latest/how-to/deploy/),
[runtime settings reference](https://extra-codeowners.readthedocs.io/en/latest/reference/runtime-settings/),
and [upgrade procedure][upgrade] before evaluating the chart.

## Compatibility and prerequisites

| Requirement | Contract |
| --- | --- |
| Kubernetes | 1.27 or later, enforced by `Chart.yaml` |
| Helm | The Helm 3.x release pinned in the repository's [`mise.toml`][toolchain] |
| GitHub CLI | A current release with `gh attestation verify` |
| Docker Buildx | Required on the administration host to resolve the image digest |
| Application image | An image matching the chart version, pinned by digest |
| Database | PostgreSQL through the exact `postgresql+psycopg` driver, configured under the application's production transport rules |
| GitHub | An installed Extra CODEOWNERS App |
| Ingress | Public HTTPS access to only the webhook endpoint |

You also need:

- registry access from the cluster, with a repository-scoped read-only pull
  credential when required
- separate Kubernetes Secrets for runtime settings, the database URL, and
  mounted GitHub credential files
- PostgreSQL backups with a tested isolated restore
- an ingress controller and TLS issuer, or equivalent externally managed
  routing.

The chart does not create application Secrets, PostgreSQL, an ingress
controller, TLS certificates, backups, or restore automation.

## What the chart creates

With default values, Helm renders:

- a bounded `pre-install,pre-upgrade` migration Job
- one `Recreate` Deployment
- one ClusterIP Service
- a dedicated runtime ServiceAccount
- a NetworkPolicy that selects both application and migration pods
- a Helm test Pod that checks `/health/live`.

The application and migration pods set `enableServiceLinks: false`.
Without that setting, Kubernetes can inject an
`EXTRA_CODEOWNERS_PORT` Service variable containing a URL, which conflicts
with the application's integer port setting. Use Kubernetes DNS for service
discovery.

The application does not call the Kubernetes API, so the chart creates no
Role, ClusterRole, or binding. Its dedicated ServiceAccount has token
automounting disabled. The migration Job also disables token automounting; set
`migrations.serviceAccountName` only when an external database identity
needs a particular pre-existing ServiceAccount.

The chart sets `EXTRA_CODEOWNERS_ENVIRONMENT=production` and requires
PostgreSQL in every application pod. The runtime Secret must replace the
image's development-only SQLite default with an exact `postgresql+psycopg`
URL.

The chart fixes the executable search path, clears dynamic-loader injection
variables, and disables TLS key logging. It leaves library, locale, character
conversion, and OpenSSL search paths to the image; the packaged psycopg binary
doesn't need chart-specific paths. The chart still rejects interpreter and
loader names—and every name beginning with `PG`—in `extraEnv` and
`migrations.extraEnv`. It rejects nonempty `extraEnvFrom` values because their
keys cannot be inspected at render time. Extension mounts are read-only and
limited to the chart's reserved secret-path prefixes.

Treat `existingSecret` and `migrations.existingSecret` as opaque, trusted
inputs: Helm cannot inspect an existing Secret at render time. Neither Secret
may contain a recognized libpq `PG*` connection variable. The application and
migrator enforce that rule at startup and fail closed if one is present, even
with an empty value.

Security-sensitive defaults also run as UID and GID 65532, drop every Linux
capability, disable privilege escalation, use a read-only root filesystem, and
select the runtime-default seccomp profile. The default Deployment uses
`Recreate`, the insecure override is off, and credential inputs remain
outside chart-managed resources. Set `highAvailability.enabled: true` to
select the reviewed two-replica rolling Deployment preset.

## Select a release

Use one exact version for the chart and image. The packaged chart's
`appVersion` selects the matching image tag unless `image.tag` or
`image.digest` overrides it. Pin `image.digest` for a deployment so a registry
tag cannot change the selected bytes.

The release workflow builds and tests `amd64` and `arm64` images on native
runners, then publishes one multi-platform tag. It signs and attests the image
and chart. Record the version, source revision, multi-platform digest, and
verification result before deploying. Use the
[deployment guide](https://extra-codeowners.readthedocs.io/en/latest/how-to/deploy/)
and [upgrade procedure][upgrade] for task steps; use this README for
chart-specific inputs, defaults, and review constraints.

## Prepare the released chart

The examples use `extra-codeowners` for both the Helm release and
namespace. Run them in a POSIX-compatible Bash shell from an
operator-controlled cluster-administration host.

If you already chose a release, set `VERSION` to its version without the
leading `v`. Otherwise the example looks up the latest stable release. It
uses the resulting version for both the image and chart, and verifies both
artifacts against the tagged commit built on `main` by the release workflow
on GitHub-hosted runners. The image must also match the immutable release asset.

```bash
set -euo pipefail
umask 077

if [[ -z "${VERSION:-}" ]]; then
  VERSION="$(gh api repos/stampbot/extra-codeowners/releases/latest --jq '.tag_name | ltrimstr("v")')"
fi
export IMAGE_REPOSITORY='ghcr.io/stampbot/extra-codeowners'
export CHART_DIRECTORY="$(mktemp -d)"

test "$(
  gh api "repos/stampbot/extra-codeowners/releases/tags/v$VERSION" \
    --jq '.draft == false and .immutable == true'
)" = true

RELEASE_SHA="$(gh api "repos/stampbot/extra-codeowners/commits/refs/tags/v$VERSION" --jq '.sha')"
[[ "$RELEASE_SHA" =~ ^[0-9a-f]{40}$ ]]
export IMAGE_DIGEST="$(
  docker buildx imagetools inspect "$IMAGE_REPOSITORY:$VERSION" |
    awk '$1 == "Digest:" {print $2; exit}'
)"
printf '%s\n' "$IMAGE_DIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$'
test "$(gh release download "v$VERSION" --repo stampbot/extra-codeowners \
  --pattern image-reference.txt --output -)" = "$IMAGE_REPOSITORY@$IMAGE_DIGEST"
gh attestation verify "oci://$IMAGE_REPOSITORY@$IMAGE_DIGEST" \
  --repo stampbot/extra-codeowners \
  --signer-workflow stampbot/extra-codeowners/.github/workflows/release.yml \
  --source-ref refs/heads/main \
  --source-digest "$RELEASE_SHA" \
  --deny-self-hosted-runners

helm pull oci://ghcr.io/stampbot/charts/extra-codeowners \
  --version "$VERSION" \
  --destination "$CHART_DIRECTORY"
export CHART_ARCHIVE="$CHART_DIRECTORY/extra-codeowners-$VERSION.tgz"
test -f "$CHART_ARCHIVE"
gh attestation verify "$CHART_ARCHIVE" \
  --repo stampbot/extra-codeowners \
  --signer-workflow stampbot/extra-codeowners/.github/workflows/release.yml \
  --source-ref refs/heads/main \
  --source-digest "$RELEASE_SHA" \
  --deny-self-hosted-runners
tar --extract --gzip --file "$CHART_ARCHIVE" --directory "$CHART_DIRECTORY"
export CHART_PATH="$CHART_DIRECTORY/extra-codeowners"
test -f "$CHART_PATH/Chart.yaml"
```

Every command must exit zero. GitHub documents the
[attestation verification command](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
`CHART_DIRECTORY` contains public files, not credentials; remove it after the
deployment. If you review a source checkout instead, set `CHART_PATH` to its
`charts/extra-codeowners` directory and prove that the checkout belongs to the
same release before continuing.

## Create narrowly scoped Secrets

Prepare four files outside version control with mode `0600` or stricter:

- `RUNTIME_ENV_FILE` contains non-database runtime settings, including the App ID
- `DATABASE_ENV_FILE` contains only the database URL
- `GITHUB_PRIVATE_KEY_FILE` contains the App PEM private key
- `GITHUB_WEBHOOK_SECRET_FILE` contains the webhook secret.

Use a webhook secret generated for this App. After the application removes one
terminal line ending, the value must contain at least 32 bytes and match the
secret configured in GitHub.

The runtime file must include the numeric App ID and these mounted paths:

```text
EXTRA_CODEOWNERS_GITHUB_APP_ID=REPLACE_WITH_NUMERIC_APP_ID
EXTRA_CODEOWNERS_GITHUB_PRIVATE_KEY_FILE=/run/secrets/extra-codeowners/github-private-key
EXTRA_CODEOWNERS_GITHUB_WEBHOOK_SECRET_FILE=/run/secrets/extra-codeowners/github-webhook-secret
```

The database file contains:

```text
EXTRA_CODEOWNERS_DATABASE_URL=postgresql+psycopg://DB_USER:DB_PASSWORD@DB_HOST:5432/DB_NAME
```

Replace the App ID and every database placeholder. The URL must use the exact
`postgresql+psycopg` driver and contain one explicit host, database, username,
and nonempty password. Percent-encode reserved characters in the username and
password. Treat the complete URL as a secret. An explicit port must be between
1 and 65535; omit it only when port 5432 is correct.

The Deployment and migration Job default to `postgresql.tlsMode: verify-full`.
Use a database hostname that matches the certificate. For a private CA, mount
the same trusted bundle in both workloads and set `sslrootcert` in the URL to
the absolute path. The chart does not provision the bundle. If your deployment
intentionally uses encryption without server verification, set
`postgresql.tlsMode: require` and remove `sslrootcert` from the URL. An explicit
remote URL `sslmode` must match the chart setting.

The URL accepts only `host`, `hostaddr`, `sslmode`, and `sslrootcert`.
`hostaddr` still requires one hostname, supplied in the URL authority or in
its `host` query parameter. Connection service files, `.pgpass`, and ambient
libpq connection variables are not supported. Both workloads disable GSSAPI
encryption and set `search_path=public`.

Export only file paths:

```bash
export RUNTIME_ENV_FILE="$HOME/.config/extra-codeowners/runtime.env"
export DATABASE_ENV_FILE="$HOME/.config/extra-codeowners/database.env"
export GITHUB_PRIVATE_KEY_FILE="$HOME/.config/extra-codeowners/private-key.pem"
export GITHUB_WEBHOOK_SECRET_FILE="$HOME/.config/extra-codeowners/webhook-secret"

test -r "$RUNTIME_ENV_FILE"
test -r "$DATABASE_ENV_FILE"
test -r "$GITHUB_PRIVATE_KEY_FILE"
test -r "$GITHUB_WEBHOOK_SECRET_FILE"
```

Create the namespace before any Secret:

```bash
kubectl create namespace extra-codeowners \
  --dry-run=client -o yaml | kubectl apply -f -
```

If the image registry requires authentication, create a pull Secret with a
dedicated read-only credential:

```bash
export REGISTRY_HOST='registry.example.com'
export REGISTRY_PULL_USER='REPLACE_WITH_READ_ONLY_PULL_USER'
test -n "$REGISTRY_PULL_TOKEN"

PULL_DOCKER_CONFIG="$(mktemp -d)"
cleanup_pull_config() {
  docker --config "$PULL_DOCKER_CONFIG" logout "$REGISTRY_HOST" \
    >/dev/null 2>&1 || true
  rm -rf -- "$PULL_DOCKER_CONFIG"
  unset REGISTRY_PULL_TOKEN
}
trap cleanup_pull_config EXIT

printf '%s' "$REGISTRY_PULL_TOKEN" |
  docker --config "$PULL_DOCKER_CONFIG" login "$REGISTRY_HOST" \
    --username "$REGISTRY_PULL_USER" --password-stdin

kubectl --namespace extra-codeowners create secret generic \
  extra-codeowners-registry \
  --type=kubernetes.io/dockerconfigjson \
  --from-file=.dockerconfigjson="$PULL_DOCKER_CONFIG/config.json"

cleanup_pull_config
trap - EXIT
```

The namespaced Secret keeps the pull credential so pods can reschedule. Remove
its local plaintext source after creation. To rotate it, replace the Secret,
prove a new pod can pull, and then revoke the old credential.

Create separate runtime, database, and GitHub Secrets:

```bash
kubectl --namespace extra-codeowners create secret generic \
  extra-codeowners-runtime \
  --from-env-file="$RUNTIME_ENV_FILE"
kubectl --namespace extra-codeowners create secret generic \
  extra-codeowners-database \
  --from-env-file="$DATABASE_ENV_FILE"
kubectl --namespace extra-codeowners create secret generic \
  extra-codeowners-github \
  --from-file=github-private-key="$GITHUB_PRIVATE_KEY_FILE" \
  --from-file=github-webhook-secret="$GITHUB_WEBHOOK_SECRET_FILE"
```

The migration Job receives only `extra-codeowners-database`. It never inherits
runtime `existingSecret`, `extraEnv`, `extraVolumes`, or
`extraVolumeMounts`. Both `extraEnvFrom` settings are unsupported and must
remain empty. Keep recognized libpq `PG*` variables out of both existing
Secrets; the chart cannot inspect those keys, and the runtime and migrator
reject them.

## Add companion objects

`extraManifests` can add non-Secret Kubernetes objects to the same Helm release.
Use it for a companion object whose lifecycle needs to follow this release, such
as an External Secrets `Password` generator and its `ExternalSecret`. Every
object needs `apiVersion`, `kind`, and `metadata.name`.

Helm renders each object as supplied. It does not evaluate template expressions
inside `extraManifests`, so a controller expression such as `{{ .password }}`
reaches that controller unchanged. If another renderer, such as an Argo CD
ApplicationSet, prepares the Helm values, escape the expression for that outer
renderer first.

The chart rejects `Secret` objects in `extraManifests`, including one nested in
a Kubernetes `List`. Helm records rendered manifests in release metadata;
create credentials through External Secrets or another dedicated
secret-management path instead.

## Configure and preflight the release

Save this non-secret configuration as `deployment-values.yaml`:

```yaml
existingSecret: extra-codeowners-runtime
extraEnv:
  - name: EXTRA_CODEOWNERS_DATABASE_URL
    valueFrom:
      secretKeyRef:
        name: extra-codeowners-database
        key: EXTRA_CODEOWNERS_DATABASE_URL
imagePullSecrets:
  - name: extra-codeowners-registry
extraVolumes:
  - name: github-credentials
    secret:
      secretName: extra-codeowners-github
      defaultMode: 0440
extraVolumeMounts:
  - name: github-credentials
    mountPath: /run/secrets/extra-codeowners
    readOnly: true
migrations:
  existingSecret: extra-codeowners-database
```

The published digest is a multi-platform index for `linux/amd64` and
`linux/arm64`, so Kubernetes selects the image for the scheduled node. If the
registry permits anonymous pulls, omit `imagePullSecrets` and do not create
`extra-codeowners-registry`.

Lint and render before installation:

```bash
helm lint "$CHART_PATH" \
  --values deployment-values.yaml \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST"

RENDERED_MANIFEST="$(mktemp)"
trap 'rm -f "$RENDERED_MANIFEST"' EXIT
helm template extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --values deployment-values.yaml \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST" \
  >"$RENDERED_MANIFEST"
test -s "$RENDERED_MANIFEST"
rm -f "$RENDERED_MANIFEST"
trap - EXIT
```

Helm validates `values.schema.json` during lint and template. Review the
rendered Deployment, migration Job, Service, ServiceAccount, and NetworkPolicy
before continuing. Secret values must not appear because the chart references
existing Secrets by name.

Never pass a secret with `--set`. Shell history and Helm release metadata
may retain it.

## Install and verify

Install the reviewed image and chart:

```bash
helm install extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --values deployment-values.yaml \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST" \
  --wait \
  --timeout=10m
```

By default, the migration hook must complete before Helm creates the
Deployment. The application then remains unready until its GitHub and database
settings are valid and a fresh authenticated App identity probe succeeds.

For Argo CD, set `migrations.asHelmHook: false`. The chart then creates an Argo
CD `Sync` hook and deletes a successful Job before the next hook is created.
Set `argocd.argoproj.io/sync-wave` through `migrations.annotations` so the
database Secret is available first. Argo waits for this hook to succeed before
it applies the Deployment. The chart owns the hook and hook-delete annotations,
so values cannot weaken that lifecycle.

When a PodDisruptionBudget is enabled, the chart puts it in the Argo sync
wave immediately after the Deployment: wave `1` by default, following the
Deployment's default wave `0`. A custom Deployment wave in
`deploymentAnnotations` moves the PDB with it. It must be a signed 64-bit
decimal integer below the maximum value so a later wave exists. No second
value needs to be kept in sync.

Argo waits for the Deployment wave to become healthy before applying the PDB.
This matters when restoring a drained release: an admission policy must see
the restored replica count before it checks `minAvailable`. Keep migrations
in an earlier wave. The annotation has no ordering effect during a plain Helm
install, and the PDB's selector and availability requirement are unchanged.
See [Argo's wave ordering](https://argo-cd.readthedocs.io/en/stable/user-guide/sync-waves/#combining-sync-waves-and-hooks).

The default startup probe calls `/health/live` every five seconds, gives each
request three seconds, and allows 60 failures. That gives initialization five
minutes before Kubernetes restarts the container. Kubernetes begins liveness
and readiness probes only after startup succeeds: liveness detects a failed
process or local task, while readiness removes an instance from webhook
traffic when a required dependency is unavailable.

Measure initialization through the production database path and secret
mounts. Set `periodSeconds * failureThreshold` above the slowest expected
startup plus operational margin, and keep Helm and rollout timeouts above that
budget. The examples use ten minutes to leave another five minutes for
scheduling and image startup.

Wait for rollout and run the live-endpoint test:

```bash
kubectl --namespace extra-codeowners rollout status \
  deployment/extra-codeowners --timeout=10m
helm test extra-codeowners --namespace extra-codeowners
kubectl --namespace extra-codeowners get \
  jobs,pods,service,serviceaccount,networkpolicy
kubectl --namespace extra-codeowners logs \
  job/extra-codeowners-migrate
```

The rollout and Helm test must exit zero. Preserve the migration Job logs with
the change record before its time-to-live expires.

The released multi-platform digest lets Kubernetes choose the matching image
for the test Pod, Deployment, and migration Job on either supported
architecture.

If rollout fails, inspect events and bounded logs:

```bash
kubectl --namespace extra-codeowners describe \
  deployment/extra-codeowners
kubectl --namespace extra-codeowners logs \
  deployment/extra-codeowners --all-pods --tail=100
```

Sanitize output before sharing it. App keys, webhook secrets, installation
tokens, database URLs, and private webhook payloads must not appear in an
issue.

## Expose the webhook

Ingress requires an installed controller and TLS issuer. Replace the example
hostname, and create `extra-codeowners-tls` with a certificate valid for
that host:

```yaml
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: extra-codeowners.example.com
      paths:
        - path: /webhooks/github
          pathType: Exact
  tls:
    - secretName: extra-codeowners-tls
      hosts:
        - extra-codeowners.example.com
```

Save it as `ingress-values.yaml` and apply it:

```bash
helm upgrade extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --reset-then-reuse-values \
  --values ingress-values.yaml
```

Expose only `POST /webhooks/github` publicly. Keep `/`,
`/api/runtime-identity`, `/api/docs`, `/api/openapi.json`,
`/docs/oauth2-redirect`, `/metrics`, both health routes, and setup routes
behind an authenticated operator path or use port forwarding.

The default NetworkPolicy permits ingress to the named HTTP port from any peer,
which works with ingress controllers across common cluster layouts. Restrict
`networkPolicy.ingressFrom` when the controller namespace and pod labels
are stable.

The policy selects application and migration pod labels. The Service and
PodDisruptionBudget select only the application component. On first install,
the pre-install migration hook runs before Helm creates ordinary resources,
including this NetworkPolicy. If the first migration needs network isolation,
apply a namespace default-deny policy or equivalent before `helm install`.
On upgrade, the existing chart policy already selects the new migration pod.

## Upgrade and roll back

Complete the
[backup and isolated restore procedure][upgrade] before every upgrade. Keep
`migrations.enabled: true` unless a separate controlled process has
already applied the exact target head.

> **Warning**
>
> The pre-upgrade hook runs before Helm applies the Deployment change. It does
> not stop the old pods. Before an upgrade that changes the database head,
> stop public webhook
> routing and suspend any GitOps controller for this release. Delete the
> HorizontalPodAutoscaler before you scale the existing Deployment to zero;
> either controller could otherwise recreate an old worker. Prove that no
> application pod remains, wait both the configured worker lease period and
> `max(300, 2 * EXTRA_CODEOWNERS_RECONCILE_INTERVAL_SECONDS)`, and only then
> run `helm upgrade`. Follow the
> [controller-safe drain procedure][upgrade]. Start only the target image after
> the migration. After readiness, independently inventory accessible open pull
> requests before restoring ingress. Reconciliation output is advisory, so
> retain native enforcement for any current check you did not verify.

Keep GitOps suspended and save the complete reviewed target settings, including
the final autoscaling or high-availability configuration, in
`target-values.yaml`. The first target upgrade must force both off:

```bash
helm upgrade extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --reset-values \
  --values target-values.yaml \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST" \
  --set autoscaling.enabled=false \
  --set highAvailability.enabled=false \
  --set replicaCount=1 \
  --wait \
  --timeout=10m
```

After the migration Job logs
`Database is at migration 0006_webhook_trace_links.` and the target Deployment
is healthy, apply the reviewed final autoscaling or high-availability settings
in a separate update. Preserve the first migration Job log before you continue:
the second hook's
`before-hook-creation` policy deletes that Job and its cluster logs. The
[upgrade runbook][upgrade] gives the evidence-capture commands.

```bash
helm upgrade extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --reset-values \
  --values target-values.yaml \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST" \
  --wait \
  --timeout=10m
```

The second update runs the migration hook again. The target migrator takes the
advisory lock, observes the exact current head, validates the target
artifact's `required-release-contract`, and exits without changing the schema.
It performs that validation even when Alembic has nothing to change. Verify
that the HPA exists when the reviewed values enable autoscaling and is absent
when they disable it. Resume GitOps or webhook ingress only after the final
Deployment and autoscaling state match those values.

Migration defaults are:

- a 60-second PostgreSQL advisory-lock wait
- no Kubernetes retry after process failure
- a 180-second Job deadline
- a one-hour completed-Job time-to-live.

The target migration Job stops Helm before the Deployment changes if it fails.
Use migration-only Secret, environment, volume, and mount values for database
authentication or CA material. Never attach runtime App credentials.

The default `Recreate` strategy avoids overlap between old and new application
pods after the migration hook. It does not satisfy a migration ledger that
requires old workers to stop before migration. Neither `Recreate` nor a
Deployment replica count overrides an active HPA or GitOps controller. Webhook
processing pauses briefly. GitHub does not automatically redeliver failed
deliveries. Inspect and redeliver them after readiness returns. Independently
verify accessible open pull requests before restoring ingress; the current
reconciliation completion output is not coverage proof.

For an upgrade without a ledger-specific drain, obtain and verify the next
compatible image, record its multi-platform digest, and use the chart from the
matching reviewed release:

```bash
helm upgrade extra-codeowners \
  "$CHART_PATH" \
  --namespace extra-codeowners \
  --reset-then-reuse-values \
  --set-string image.repository="$IMAGE_REPOSITORY" \
  --set-string image.digest="$IMAGE_DIGEST"
kubectl --namespace extra-codeowners rollout status \
  deployment/extra-codeowners --timeout=10m
```

`--reset-then-reuse-values` starts with the new chart defaults and then
applies existing overrides. Plain `--reuse-values` can silently miss new
safety defaults. Review `helm get values` and the new `values.yaml`
before every upgrade.

If health checks fail, compare the database head with the previous artifact's
[required head][upgrade-notes]. If the head did not change and the upgrade
notes permit application rollback:

```bash
helm history extra-codeowners --namespace extra-codeowners
helm rollback extra-codeowners REVISION \
  --namespace extra-codeowners --wait --timeout=10m
```

Replace `REVISION` with the known-good revision from `helm history`.
Helm rollback does not reverse database changes.

If the head changed, do not start the old image against the migrated database.
Restore native GitHub code-owner enforcement, stop the service, preserve the
failed database, and restore the verified backup into a new empty database.
Validate that restore with the old artifact before rolling the Deployment
back. Additive SQL does not create an exception.

## Scaling and disruption

The application serves webhooks and executes leased work in the same process.
Every pod shares PostgreSQL leases, claim generations, exact-head fences,
authority fences, and GitHub rate-limit backpressure. It is safe to run more
than one pod against the same PostgreSQL database. The high-availability preset
refuses SQLite because a SQLite file cannot coordinate work across Kubernetes
nodes; the chart also rejects a replica count or HPA maximum above one without
that preset.

For the normal two-node deployment, use the built-in preset:

```yaml
highAvailability:
  enabled: true
autoscaling:
  enabled: false
```

The preset runs two replicas, uses `RollingUpdate`, requires the replicas to
land on different hosts, adds a zone-spread preference, and keeps one pod
available during voluntary disruption. It does not invent extra nodes. On a
one-node cluster, the second pod stays Pending, which is the safer failure
than quietly scheduling both copies on the same host.

With autoscaling, set `autoscaling.minReplicas` to at least
`highAvailability.replicas`; chart validation rejects a smaller value. The CPU
autoscaler still needs a working metrics API and meaningful CPU requests. Do
not scale on CPU alone to chase queue depth: GitHub API capacity, not CPU, is
the shared limit.

The application has no separate worker command, so this chart creates one
Deployment. Separate ingress and worker Deployments are not supported.

The preset protects ordinary pod, node, and voluntary-disruption failures. It
does not make an incompatible database migration safe to roll back. Before an
Alembic head change, follow the matching release's migration and rollback
instructions.

## Understand the insecure policy override

`allowInsecureChanges: true` sets
`EXTRA_CODEOWNERS_ALLOW_INSECURE_CHANGES=true` for every application service
pod in the release. It removes the built-in non-delegable list, so an enrolled
App may satisfy changes to:

- supported `CODEOWNERS` files
- Extra CODEOWNERS policy
- `/stampbot.toml`
- workflows under `.github/workflows/`
- local actions under `.github/actions/`.

Organization guardrails and normal delegation matching still apply. This is a
deployment-wide authority change, not a repository override. The default is
`false`, and Helm notes print a security warning when it is true.

## Configure egress policy

Egress isolation is disabled by default because the application needs GitHub,
PostgreSQL, DNS, and possibly telemetry. GitHub API addresses are not a stable
Kubernetes CIDR contract.

Clusters with an egress proxy or gateway may set
`networkPolicy.egressEnabled: true` and provide complete rules in
`networkPolicy.egress`. An empty list then denies all egress, so readiness
and the migration Job fail. The migration pod still receives no GitHub
credentials even when a shared rule permits GitHub traffic.

## Observe queue latency

The application always exposes Prometheus metrics at `/metrics`. The chart can
also create a `ServiceMonitor`, two focused `PrometheusRule` alerts, and a
Grafana dashboard ConfigMap. All three integrations are disabled by default,
so clusters without Prometheus Operator or Grafana CRDs can install the chart
unchanged.

For a cluster whose Prometheus instance selects `release:
kube-prometheus-stack` and whose Grafana sidecar watches
`grafana_dashboard: "1"`, enable the integrations alongside the high
availability preset:

```yaml
highAvailability:
  enabled: true
monitoring:
  serviceMonitor:
    enabled: true
    labels:
      release: kube-prometheus-stack
  prometheusRule:
    enabled: true
    labels:
      release: kube-prometheus-stack
      severity: warning
  dashboard:
    enabled: true
```

The ServiceMonitor scrapes the chart's named `http` Service port at
`/metrics`. The alerts cover an old interactive queue item and a stalled
reconciliation; tune their thresholds to the deployment's webhook and
recovery objectives. The dashboard uses only bounded metric labels, so it
does not list repositories or pull requests.

For a slow-check investigation, enable the application's optional OTLP tracing
with `extraEnv`. Start at the default ten-percent sample ratio and leave
private trace metadata disabled. Traces contain repository or pull-request
identifiers only when the explicit private-metadata setting is enabled. See
the [operations runbook][operate] for the settings, privacy boundary, and
investigation sequence. If egress isolation is enabled, allow traffic to the
chosen OTLP collector as well as GitHub, PostgreSQL, and DNS.

## Uninstall without dropping enforcement

> [!WARNING]
> Restore repository enforcement before stopping the check publisher. After
> the App loses access, it may be unable to revoke an earlier success.

For every repository that depends on Extra CODEOWNERS:

1. Re-enable GitHub's native **Require review from Code Owners** rule.
2. Confirm that GitHub reports the native rule as active. Then open a test pull
   request for a path delegated to an App, let the allowed App review make
   `Extra CODEOWNERS / approval` succeed, and leave it without human code-owner
   approval. Verify that the native rule is the remaining blocker.
3. Only after that verification, remove `Extra CODEOWNERS / approval` and its
   expected App source from the ruleset or branch protection.

Only then uninstall:

```bash
helm uninstall extra-codeowners \
  --namespace extra-codeowners --wait --timeout=10m
kubectl --namespace extra-codeowners delete secret \
  extra-codeowners-registry --ignore-not-found
```

Keep the App installation and repository access until native enforcement has
been restored and verified. The project does not assume GitHub invalidates an
old success automatically.

Helm uninstall does not delete externally created runtime, database, GitHub,
registry, or TLS Secrets. It also does not delete PostgreSQL or external
infrastructure. Remove each only after confirming that no other deployment
uses it and after satisfying audit-retention requirements.

Revoke the registry credential after the last pod stops. If the deployment
used an operator-owned temporary image copy, delete exactly
`IMAGE_REPOSITORY@IMAGE_DIGEST`, confirm that a pull by digest fails, and
then remove any remaining tag. Never delete a shared upstream release artifact.

## Values reference

`values.schema.json` rejects unknown top-level properties and validates typed
constraints. Template validation enforces the remaining cross-field and
security restrictions during `helm lint`, `helm template`, `helm install`,
and `helm upgrade`. The checked-in `values.yaml` repeats the default
descriptions.

| Value | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `replicaCount` | integer | `1` | At least 0; ignored when autoscaling or high availability is enabled. Use 0 only for a controlled drain. |
| `highAvailability.enabled` | boolean | `false` | Enables the two-replica PostgreSQL preset. It overrides `replicaCount`, uses a rolling Deployment, creates a PDB, and supplies anti-affinity and topology spreading. |
| `highAvailability.replicas` | integer | `2` | At least 2. Replica count when the HA preset is enabled and autoscaling is disabled. |
| `highAvailability.minAvailable` | integer | `1` | Number of replicas that must remain available during a voluntary disruption. It must be lower than `replicas`. |
| `revisionHistoryLimit` | integer | `3` | At least 0 old ReplicaSets. |
| `deploymentStrategy.type` | enum | `Recreate` | `Recreate` or `RollingUpdate`. |
| `deploymentStrategy.rollingUpdate.maxUnavailable` | integer or percentage | unset | Nonnegative; valid only with `RollingUpdate`. |
| `deploymentStrategy.rollingUpdate.maxSurge` | integer or percentage | unset | Nonnegative; valid only with `RollingUpdate`. |
| `deploymentAnnotations` | string map | `{}` | Adds annotations to the Deployment resource, for example a Reloader Secret-change trigger. |
| `image.repository` | string | `ghcr.io/stampbot/extra-codeowners` | Public image published with each Extra CODEOWNERS release. |
| `image.pullPolicy` | enum | `IfNotPresent` | `Always`, `IfNotPresent`, or `Never`. |
| `image.tag` | string | empty | Overrides the chart app version. Leave it empty to use the image tag released with the chart. |
| `image.digest` | string | empty | Empty or `sha256:` plus 64 lowercase hex characters; overrides the tag. |
| `imagePullSecrets` | array | `[]` | Objects containing a nonempty `name`. |
| `postgresql.tlsMode` | enum | `verify-full` | Applies to both the Deployment and migration Job. `require` encrypts the connection but does not verify the server. |
| `nameOverride` | string | empty | Replaces the chart-name portion of resource names. |
| `fullnameOverride` | string | empty | Replaces the complete generated resource name. |
| `serviceAccount.create` | boolean | `true` | Creates the dedicated runtime account. |
| `serviceAccount.automountServiceAccountToken` | boolean | `false` | Mounts a Kubernetes API token when true. |
| `serviceAccount.annotations` | string map | `{}` | Adds ServiceAccount annotations. |
| `serviceAccount.name` | string | empty | Created-account override, or existing account when creation is false. |
| `podAnnotations` | string map | `{}` | Adds application pod annotations. |
| `podLabels` | string map | `{}` | Adds labels; cannot override chart name, instance, or component labels. |
| `podSecurityContext` | object | nonroot, GID 65532 volumes, `RuntimeDefault` seccomp | Applies at pod level. |
| `securityContext` | object | UID/GID 65532, read-only root, no capabilities | Applies to application and migration containers. |
| `existingSecret` | string | empty | Opaque, trusted runtime Secret exposed with `envFrom`; never created or key-validated by the chart. It must not contain a recognized libpq `PG*` variable; runtime validation fails closed if it does. |
| `allowInsecureChanges` | boolean | `false` | Disables only built-in non-delegable paths for every served installation. |
| `extraEnvFrom` | array | `[]` | Reserved. Any nonempty value is rejected because the chart cannot validate imported names. Use `extraEnv` with explicit `valueFrom` entries. |
| `extraEnv` | array | `[]` | `EnvVar` objects with `name` and exactly one of `value` or `valueFrom`. Cannot override chart-managed variables or set a name beginning with `PG`, `PATH`, `PYTHON*`, `LD_*`, `DYLD_*`, `GCONV_PATH`, `LOCPATH`, `OPENSSL_*`, or `SSLKEYLOGFILE`. |
| `extraVolumes` | array | `[]` | Volume objects with `name`; `tmp` is reserved. |
| `extraVolumeMounts` | array | `[]` | Read-only mounts at or below `/run/secrets/extra-codeowners`; other paths are rejected. |
| `extraManifests` | object array | `[]` | Trusted companion objects, each with `apiVersion`, `kind`, and `metadata.name`. Helm renders them without evaluating their template expressions. `Secret` objects, including ones nested in a Kubernetes `List`, are rejected because release metadata would contain their data. |
| `extraArgs` | string array | `[]` | Replaces image arguments without replacing its entrypoint. |
| `migrations.enabled` | boolean | `true` | Runs the pre-install and pre-upgrade Alembic Job. |
| `migrations.asHelmHook` | boolean | `true` | Runs the migration as a Helm pre-install and pre-upgrade hook. Set false for an Argo CD Sync hook; use `migrations.annotations` to set its sync wave. |
| `migrations.lockTimeoutSeconds` | number | `60` | Greater than 0 and at most 300 seconds. |
| `migrations.activeDeadlineSeconds` | integer | `180` | 1 through 3600 seconds. |
| `migrations.backoffLimit` | integer | `0` | 0 through 10 Kubernetes retries. |
| `migrations.ttlSecondsAfterFinished` | integer | `3600` | 60 through 604800 seconds. |
| `migrations.annotations` | string map | `{}` | Additional annotations. Helm hook and Argo hook lifecycle annotations are reserved. |
| `migrations.serviceAccountName` | string | empty | Existing migration identity; empty uses the namespace's default account. |
| `migrations.existingSecret` | string | empty | Opaque, trusted migration-only Secret exposed with `envFrom`; its keys are not validated by the chart. It must not contain a recognized libpq `PG*` variable; migrator validation fails closed if it does. |
| `migrations.extraEnvFrom` | array | `[]` | Reserved. Any nonempty value is rejected; use explicit `migrations.extraEnv` entries. |
| `migrations.extraEnv` | array | `[]` | Migration-only `EnvVar` objects with `name` and exactly one of `value` or `valueFrom`. Cannot override the production environment or set any `PG*`, interpreter, or loader name rejected by runtime `extraEnv`. |
| `migrations.extraVolumes` | array | `[]` | Migration-only volumes; `tmp` is reserved. |
| `migrations.extraVolumeMounts` | array | `[]` | Read-only mounts at or below `/run/secrets/extra-codeowners`; other paths are rejected. |
| `service.type` | enum | `ClusterIP` | `ClusterIP`, `NodePort`, or `LoadBalancer`. |
| `service.port` | integer | `80` | 1 through 65535. |
| `service.annotations` | string map | `{}` | Adds Service annotations. |
| `monitoring.serviceMonitor.enabled` | boolean | `false` | Creates a Prometheus Operator `ServiceMonitor` for `/metrics`. |
| `monitoring.serviceMonitor.labels` | string map | `{}` | Extra labels used by a Prometheus instance to select the ServiceMonitor. |
| `monitoring.serviceMonitor.interval` | duration | `30s` | Prometheus scrape interval. |
| `monitoring.serviceMonitor.scrapeTimeout` | duration | `10s` | Per-scrape timeout. |
| `monitoring.serviceMonitor.sampleLimit` | integer or null | `null` | Optional maximum samples from one scrape. Set it only when the installed ServiceMonitor CRD supports `sampleLimit`; `0` leaves the Prometheus default. |
| `monitoring.prometheusRule.enabled` | boolean | `false` | Creates alerts for stalled interactive work, stalled merge candidates, and stale reconciliation. |
| `monitoring.prometheusRule.labels` | string map | `severity: warning` | Labels used to select the rule. The alerts also use its `severity`. |
| `monitoring.prometheusRule.interactiveQueueStalledSeconds` | integer | `60` | Alert threshold for the oldest interactive evaluation or invalidation. |
| `monitoring.prometheusRule.candidateQueueStalledSeconds` | integer | `120` | Alert threshold for the oldest pending candidate event, due recheck, or withdrawal. The threshold must be exceeded for one minute. |
| `monitoring.prometheusRule.reconciliationStalledSeconds` | integer | `900` | Alert threshold for the last successful reconciliation. |
| `monitoring.dashboard.enabled` | boolean | `false` | Creates the Grafana dashboard ConfigMap. |
| `monitoring.dashboard.labels` | string map | `grafana_dashboard: "1"` | Labels expected by the Grafana dashboard sidecar. |
| `monitoring.dashboard.annotations` | string map | `grafana_folder: Extra CODEOWNERS` | Dashboard-sidecar annotations, including the default folder. |
| `ingress.enabled` | boolean | `false` | Creates an Ingress when true. |
| `ingress.className` | string | empty | Selects the ingress controller. |
| `ingress.annotations` | string map | `{}` | Adds controller-specific annotations. |
| `ingress.hosts` | array | example host and exact webhook path | At least one host; every path starts with `/` and has a valid Kubernetes path type. |
| `ingress.tls` | array | `[]` | Entries require a nonempty Secret name and at least one host. |
| `resources.requests` | object | `100m` CPU, `128Mi` memory | Application and migration requests. |
| `resources.limits` | object | `512Mi` memory | No CPU limit by default. |
| `probes.startup.enabled` | boolean | `true` | Protects database and GitHub initialization from premature liveness restarts. |
| `probes.startup.path` | string | `/health/live` | Must start with `/`. |
| `probes.startup.initialDelaySeconds` | integer | `0` | At least 0. |
| `probes.startup.periodSeconds` | integer | `5` | At least 1. |
| `probes.startup.timeoutSeconds` | integer | `3` | At least 1. |
| `probes.startup.failureThreshold` | integer | `60` | At least 1; the defaults allow five minutes for startup. |
| `probes.liveness.enabled` | boolean | `true` | Enables the process-health probe. |
| `probes.liveness.path` | string | `/health/live` | Must start with `/`. |
| `probes.liveness.initialDelaySeconds` | integer | `10` | At least 0. |
| `probes.liveness.periodSeconds` | integer | `10` | At least 1. |
| `probes.liveness.timeoutSeconds` | integer | `3` | At least 1. |
| `probes.liveness.failureThreshold` | integer | `3` | At least 1. |
| `probes.readiness.enabled` | boolean | `true` | Enables the dependency-aware readiness probe. |
| `probes.readiness.path` | string | `/health/ready` | Must start with `/`. |
| `probes.readiness.initialDelaySeconds` | integer | `5` | At least 0. |
| `probes.readiness.periodSeconds` | integer | `10` | At least 1. |
| `probes.readiness.timeoutSeconds` | integer | `3` | At least 1. |
| `probes.readiness.failureThreshold` | integer | `3` | At least 1. |
| `autoscaling.enabled` | boolean | `false` | Creates a CPU HorizontalPodAutoscaler. |
| `autoscaling.minReplicas` | integer | `2` | At least 1. |
| `autoscaling.maxReplicas` | integer | `5` | At least 1. |
| `autoscaling.targetCPUUtilizationPercentage` | integer | `70` | 1 through 100. |
| `podDisruptionBudget.enabled` | boolean | `false` | Creates a PodDisruptionBudget. |
| `podDisruptionBudget.minAvailable` | integer or percentage | `1` | Nonnegative integer or digits followed by `%`. |
| `networkPolicy.enabled` | boolean | `true` | Selects application and migration pods. |
| `networkPolicy.ingressFrom` | array | `[]` | Empty permits all peers to the named HTTP port. |
| `networkPolicy.egressEnabled` | boolean | `false` | Adds egress isolation when true. |
| `networkPolicy.egress` | array | `[]` | Complete egress rules; empty with isolation enabled denies all egress. |
| `terminationGracePeriodSeconds` | integer | `30` | At least 1 second. This is the whole pod's budget for active HTTP work, worker jobs, reconciliation, and cleanup. Set it above the measured worst-case drain time. |
| `priorityClassName` | string | empty | Existing PriorityClass name. |
| `nodeSelector` | string map | `{}` | Node label constraints. |
| `tolerations` | array | `[]` | Kubernetes toleration objects. |
| `affinity` | object | `{}` | Kubernetes affinity rules. |
| `topologySpreadConstraints` | array | `[]` | Kubernetes topology spread constraints. |

[upgrade]: https://extra-codeowners.readthedocs.io/en/latest/how-to/upgrade/
[upgrade-notes]: https://extra-codeowners.readthedocs.io/en/latest/reference/upgrade-notes/
[operate]: https://extra-codeowners.readthedocs.io/en/latest/how-to/operate/
[toolchain]: https://github.com/stampbot/extra-codeowners/blob/main/mise.toml
