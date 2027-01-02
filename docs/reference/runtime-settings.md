# App runtime settings

Use these settings when running the Extra CODEOWNERS service. To enroll an App
or change what it can approve, use the [policy reference](configuration.md)
instead.

Environment variables use the `EXTRA_CODEOWNERS_` prefix. The service loads a
local `.env` file when present. Unknown keys in that file and values outside
the documented bounds are errors. The `serve` command can override host and
port. Other process variables are ignored except for the libpq connection
variables described below.

## Service settings

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_ENVIRONMENT` | string | `development` | One of `development`, `test`, or `production`. Production refuses to start without the GitHub App ID, private key, and webhook secret. |
| `EXTRA_CODEOWNERS_LOG_LEVEL` | string | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. Avoid debug logging for private production repositories unless its data handling has been reviewed. |
| `EXTRA_CODEOWNERS_HOST` | string | `127.0.0.1` | Bind address. Use `0.0.0.0` only inside an appropriately isolated container or host. |
| `EXTRA_CODEOWNERS_PORT` | integer | `8000` | Inclusive range `1` through `65535`. |
| `EXTRA_CODEOWNERS_PUBLIC_URL` | absolute HTTP(S) URL or null | null | Public origin used to construct the App Manifest webhook and one-use callback URLs. Setup mode requires an `https://` origin with no credentials, no path other than `/`, and no query or fragment; otherwise this setting is optional. |
| `EXTRA_CODEOWNERS_DATABASE_URL` | SQLAlchemy URL | `sqlite:///./extra-codeowners.db` | Durable queue and audit store. Production requires PostgreSQL through the exact `postgresql+psycopg` driver. The URL must contain one explicit host or Unix-socket path, database, username, and nonempty password. Treat the complete value as a secret. SQLite remains available for development and tests. |

The production URL is the only database connection source. Percent-encode
reserved characters in its username and password. Hostless and
comma-separated multi-host URLs are rejected, as is an authority host combined
with a query-string `host`. An explicit authority port must be between 1 and
65535; omission uses PostgreSQL's default port 5432.

Set `EXTRA_CODEOWNERS_POSTGRES_TLS_MODE` to `verify-full` (default) or
`require`. The application and migrator use the same policy. Verified TLS
uses the Python distribution's default CA bundle if present, otherwise
libpq's system trust store. For the system store, unset `SSL_CERT_FILE` and
`SSL_CERT_DIR`; use an explicit `sslrootcert` path to select a different bundle.

These query parameters are supported:

| Parameter | Constraint |
| --- | --- |
| `host` | Supplies the one host or Unix-socket path only when the URL authority omits its host. |
| `hostaddr` | Supplies one nonempty address. Requires an explicit host and makes the route remote. |
| `sslmode` | Optional. A remote URL inherits the configured mode when omitted and must match it when set. An operator-controlled loopback or Unix-socket route may use `disable` when `hostaddr` is absent. |
| `sslrootcert` | Optional. In `verify-full` mode only, selects `system` or an absolute CA bundle path. It is rejected for encryption-only and local plaintext connections. |

Unknown query parameters are rejected. In particular, `service` URLs,
`PGSERVICE`, and `PGSERVICEFILE` are unsupported. The application also supplies
the password directly, so it does not use `.pgpass`; `PGPASSFILE` is rejected.
The runtime and migrator set `gssencmode=disable` so GSSAPI encryption cannot
bypass the required SSL transport. They pin `search_path=public` instead of
accepting caller-supplied libpq `options`.

Production startup and database commands reject these ambient variables when
they are present, even with an empty value:

| Category | Rejected variables |
| --- | --- |
| Route and credentials | `PGDATABASE`, `PGHOST`, `PGHOSTADDR`, `PGPASSWORD`, `PGPASSFILE`, `PGPORT`, `PGSERVICE`, `PGSERVICEFILE`, `PGUSER` |
| Connection and session | `PGAPPNAME`, `PGCLIENTENCODING`, `PGCONNECT_TIMEOUT`, `PGDATESTYLE`, `PGLOADBALANCEHOSTS`, `PGMAXPROTOCOLVERSION`, `PGMINPROTOCOLVERSION`, `PGOPTIONS`, `PGTARGETSESSIONATTRS`, `PGTZ` |
| Transport security | `PGCHANNELBINDING`, `PGGSSDELEGATION`, `PGGSSENCMODE`, `PGGSSLIB`, `PGKRBSRVNAME`, `PGREQUIREAUTH`, `PGREQUIREPEER`, `PGREQUIRESSL`, `PGSSLCERT`, `PGSSLCERTMODE`, `PGSSLCOMPRESSION`, `PGSSLCRL`, `PGSSLCRLDIR`, `PGSSLKEY`, `PGSSLMAXPROTOCOLVERSION`, `PGSSLMINPROTOCOLVERSION`, `PGSSLMODE`, `PGSSLNEGOTIATION`, `PGSSLROOTCERT`, `PGSSLSNI`, `PGSYSCONFDIR` |

PostgreSQL access has fixed fail-fast budgets:

| Operation | Timeout |
| --- | --- |
| Establish a connection | 3 seconds |
| Obtain a pooled connection | 2 seconds |
| Execute an ordinary statement | 3 seconds |

Advisory-lock acquisition replaces the statement timeout with that operation's bounded guard wait. These values are not runtime settings. A database path that cannot reliably meet them causes webhook acceptance or worker operations to fail closed and retry where applicable.

## GitHub settings

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_GITHUB_APP_ID` | positive integer or null | null | Numeric ID of this Extra CODEOWNERS App. Required for GitHub processing. |
| `EXTRA_CODEOWNERS_GITHUB_PRIVATE_KEY` | secret string or null | null | Inline PEM private key. Literal `\n` sequences are converted to newlines. Mutually exclusive with the file setting. |
| `EXTRA_CODEOWNERS_GITHUB_PRIVATE_KEY_FILE` | path or null | null | File containing the PEM private key. Preferred for deployed workloads. Mutually exclusive with the inline setting. |
| `EXTRA_CODEOWNERS_GITHUB_WEBHOOK_SECRET` | secret string or null | null | Inline webhook HMAC secret. Production requires at least 32 UTF-8 bytes. Mutually exclusive with the file setting. |
| `EXTRA_CODEOWNERS_GITHUB_WEBHOOK_SECRET_FILE` | path or null | null | File containing the webhook HMAC secret. Production requires at least 32 bytes after one terminal line ending is removed. Preferred for deployed workloads. Mutually exclusive with the inline setting. |
| `EXTRA_CODEOWNERS_GITHUB_API_URL` | absolute HTTP(S) URL | `https://api.github.com` | REST API origin. Production requires HTTPS. Alternate GitHub deployments are not supported until version-specific integration tests exist. |
| `EXTRA_CODEOWNERS_GITHUB_API_VERSION` | string | `2026-03-10` | Value of `X-GitHub-Api-Version`, currently a [supported GitHub REST API version](https://docs.github.com/en/rest/about-the-rest-api/api-versions). Change only after compatibility testing. |
| `EXTRA_CODEOWNERS_GITHUB_IDENTITY_PROBE_INTERVAL_SECONDS` | number | `30` | Seconds between authenticated App identity probes; inclusive range `5` through `300`. Each probe calls `GET /app` with the configured private key and requires the returned App ID to equal `EXTRA_CODEOWNERS_GITHUB_APP_ID`. |
| `EXTRA_CODEOWNERS_GITHUB_IDENTITY_FRESHNESS_SECONDS` | number | `90` | Maximum age in seconds of the last successful identity probe; inclusive range `10` through `900`. It must be at least twice the probe interval. Readiness fails after this window without a successful refresh. |
| `EXTRA_CODEOWNERS_GITHUB_MAX_IN_FLIGHT_REQUESTS` | integer | `8` | Maximum GitHub requests in flight per process; inclusive range `1` through `64`. A durable rate-limit circuit pauses claims for the affected installation, or every installation for an App-wide limit, across all pods. |
| `EXTRA_CODEOWNERS_GITHUB_RECOVERY_RESERVE_PERCENT` | integer | `20` | Percentage of each installation's observed REST core limit held back from recovery and background discovery; inclusive range `1` through `90`. Discovery blocking a direct event stops at half that reserve, rounded down to whole requests. Direct events and identified revocations can use the remainder. Replicas share the budget in the database. This does not increase GitHub's quota or reserve GraphQL points. |

Secret-file readers support projected Kubernetes Secret symlinks while limiting
resolution to 16 symlinks and 256 path operations. The resolved target must be
a regular UTF-8 file no larger than 64 KiB. The service opens every path
component with no-follow descriptor flags and rejects a file that changes
while it is read.

Readers remove at most one terminal LF or CRLF, as commonly added by secret
tooling, and preserve all other bytes. Inline private keys may use literal
`\n` sequences for PEM line breaks; webhook secrets are not newline-expanded.
Empty credential values do not make the service ready.

GitHub connect, pool, read, and write waits each use a fixed 20-second
inactivity timeout. The client also applies a 20-second wall-clock deadline to
each non-streaming request, including the reconciliation requests used during
graceful shutdown. These limits are not runtime settings.

## Tracing settings

Tracing is disabled unless an operator enables it. When enabled, Extra
CODEOWNERS exports OpenTelemetry spans over OTLP/HTTP. The service starts a new
trace for its own work; it does not accept a `traceparent` value from an
unauthenticated GitHub webhook.

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_TRACING_ENABLED` | boolean | `false` | Enables OTLP trace export. It requires `EXTRA_CODEOWNERS_TRACING_OTLP_ENDPOINT`. |
| `EXTRA_CODEOWNERS_TRACING_OTLP_ENDPOINT` | absolute HTTP(S) URL or null | null | OTLP/HTTP traces endpoint, such as `http://opentelemetry-collector.observability.svc:4318/v1/traces`. Credentials, query strings, and fragments are rejected. Treat the destination as an operator-controlled telemetry boundary. |
| `EXTRA_CODEOWNERS_TRACING_SAMPLE_RATIO` | number | `0.1` | Fraction from `0` through `1` of new traces to record. Start with `0.1` in a busy production installation; use `1` temporarily while investigating a performance incident. |
| `EXTRA_CODEOWNERS_TRACING_INCLUDE_PRIVATE_METADATA` | boolean | `false` | Adds repository, pull-request, delivery, queue, and API-path details to traces and records exception events. Leave disabled unless the trace backend has suitable access control and retention. |

Every trace has fixed service, version, environment, operation, queue-kind, and
work-class attributes. With private metadata disabled, it omits repository
names, pull numbers, commit SHAs, delivery IDs, API paths, payloads, headers,
tokens, and exception text. Sampled spans bind `trace_id` and `span_id` to the
structured logs emitted inside that span. Unsampled work does not add those
fields, so logs do not imply that a trace exists.

For sampled, verified direct webhooks, the service retains an opaque local span
identity with the delivery and links the later worker attempt to it. This does
not import a `traceparent` header from GitHub and does not add GitHub metadata
to the normal trace attributes. Delivery retention limits how long the worker
can create that link.

The service attempts an identity probe during startup and continues in the
background. A failed refresh does not erase a still-fresh success, which
avoids dropping readiness for one transient request. Once the freshness window
expires, `/health/ready` reports `github_credentials: false` until an
authenticated `GET /app` succeeds with the exact configured App ID. Liveness
does not depend on this probe.

## Queue and reconciliation settings

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_REQUIRE_POSTGRESQL` | boolean | `false` | Rejects startup unless the durable store is PostgreSQL. Enable it for a multi-pod deployment; SQLite is suitable only for one development or test process. The Helm high-availability preset enables it automatically. |
| `EXTRA_CODEOWNERS_WORKER_ENABLED` | boolean | `true` | Runs the pull-request evaluation and authority fan-out worker in this service process. At least one worker must share the durable store. |
| `EXTRA_CODEOWNERS_WORKER_POLL_SECONDS` | number | `0.5` | Queue poll interval in seconds; inclusive range `0.05` through `60`. Notifications can wake idle workers sooner. Each PostgreSQL worker process uses one additional connection for `LISTEN`. SQLite signals stay in process. |
| `EXTRA_CODEOWNERS_WORKER_LEASE_SECONDS` | integer | `120` | Job lease in seconds; inclusive range `30` through `3600`. Must exceed normal evaluation time. |
| `EXTRA_CODEOWNERS_WORKER_RETRY_MAX_SECONDS` | integer | `60` | Maximum ordinary exponential-backoff delay in seconds; inclusive range `5` through `3600`. Evaluation and authority failures retry indefinitely because abandoning invalidation or reevaluation work could leave a stale success visible. A GitHub rate-limit response instead uses the provider's bounded `Retry-After` delay and does not advance the ordinary backoff attempt. |
| `EXTRA_CODEOWNERS_AUTHORITY_INACCESSIBLE_RETRY_MAX_SECONDS` | integer | `21600` | Maximum delay for an authority `404` or `410` when membership cannot rule out the repository; range `300` through `86400`. Authority retries start at five minutes. Exact-head invalidation uses the longer of this and the worker limit for missing installation tokens (404) and missing commits (422), starting with the normal short retries. A new generation wakes the job immediately. |
| `EXTRA_CODEOWNERS_WORKER_FOREGROUND_CONCURRENCY` | integer | `2` | Foreground evaluation consumers per process; inclusive range `1` through `16`. They claim only direct webhook or operator work. |
| `EXTRA_CODEOWNERS_WORKER_RECOVERY_CONCURRENCY` | integer | `1` | Recovery evaluation consumers per process; inclusive range `1` through `4`. They take periodic work first and borrow foreground work only when recovery is empty. |
| `EXTRA_CODEOWNERS_WORKER_AUTHORITY_CONCURRENCY` | integer | `1` | Authority fan-out consumers per process; inclusive range `1` through `4`. Authority rows still block only their affected installation or repository scope. |
| `EXTRA_CODEOWNERS_WORKER_INVALIDATION_CONCURRENCY` | integer | `2` | Exact-head invalidation consumers per process; inclusive range `2` through `4`. One lane takes direct invalidations first and one takes recovery invalidations first. Each borrows the other class only when its own queue is empty. |
| `EXTRA_CODEOWNERS_AUTHORITY_FANOUT_CONCURRENCY` | integer | `4` | Maximum concurrent operations per authority scan and maximum PRs per base refresh group. Also limits concurrent team lookups per evaluation. Range: `1` through `8`. The per-process GitHub request limit still applies. |
| `EXTRA_CODEOWNERS_AUTHORITY_BRANCH_LISTING_MAX_BRANCHES` | integer | `10` | Maximum number of branches one authority pass lists separately, at one unconditional request per branch; inclusive range `0` through `100`. A pass naming more branches reads the repository's whole PR listing, which costs one request per 100 PRs, open and closed. A pass within the limit also reads that listing when a [branch listing can't be used](../explanation/architecture.md#authority-discovery-listings). `0` always reads the repository listing. |
| `EXTRA_CODEOWNERS_WEBHOOK_INVALIDATION_TIMEOUT_SECONDS` | number | `5.0` | Inclusive range `0.1` through `8.0`. Bounds both the best-effort direct-trigger GitHub API fast path and the wait that orders authority-event acceptance against an in-flight Check Run, keeping both below GitHub's 10-second response deadline. A direct-trigger fast-path timeout does not discard the queued evaluation. An authority-guard timeout prevents acceptance and returns `503` so an operator can redeliver the event. |
| `EXTRA_CODEOWNERS_RECONCILE_ENABLED` | boolean | `true` | Periodically reads every visible open pull request. It queues a changed head immediately and queues an unchanged head again after its recheck deadline. Disabling it also disables automatic delivery-ID pruning. |
| `EXTRA_CODEOWNERS_RECONCILE_INTERVAL_SECONDS` | integer | `300` | Delay after each successful installation scan, and maximum idle wait before checking App scope again; inclusive range `60` through `86400` seconds. Deferred installations use their own retry deadlines without rescanning healthy installations early. Deadlines are local to the elected process and reset on takeover. This does not limit scan duration or missed-event recovery time. |
| `EXTRA_CODEOWNERS_RECONCILE_RECHECK_SECONDS` | integer | `900` | Minimum age of a successful unchanged-head evaluation before reconciliation queues it again; inclusive range `60` through `604800`. Every scan still compares GitHub's visible open-PR head, so a head change is queued immediately. A recheck of an unchanged head writes the check only when the result changes. |
| `EXTRA_CODEOWNERS_WEBHOOK_DELIVERY_RETENTION_DAYS` | integer | `30` | Retain accepted GitHub delivery IDs for replay deduplication; inclusive range `1` through `3650` days. The elected reconciler prunes older IDs, unused finished head epochs, and stale reconciliation fingerprints on each run. |

## Policy and security settings

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_ORG_CONFIG_REPOSITORY` | string | `.github` | Literal repository name used for organization policy: `1`–`100` characters, with no `/` or `\`, and not `.` or `..`. Changing it creates a different trust-policy location and changes which repository is excluded from evaluation. |
| `EXTRA_CODEOWNERS_POLICY_PATH` | string | `.github/extra-codeowners.toml` | Literal relative POSIX path used for organization and repository policy. Empty, absolute, wildcard, backslash, `.`-segment, and `..`-segment forms are rejected. The effective path is non-delegable by default. A repository may opt only that path into normal App delegation with `allow_delegation_for_policy_file = true`; an organization guardrail still overrides it. Coordinate any change across both policy scopes. |
| `EXTRA_CODEOWNERS_CHECK_NAME` | string | `Extra CODEOWNERS / approval` | Printable PR-head Check Run name after surrounding whitespace is removed; length `1` through `255`. `Extra CODEOWNERS / merge candidate` is reserved for queue admission and candidate checks. |
| `EXTRA_CODEOWNERS_EXPERIMENTAL_MERGE_QUEUE_REPOSITORY` | string | unset | One `owner/repository` route per deployment. Set it with the repository ID below; the organization policy repository is excluded. Requires a worker. |
| `EXTRA_CODEOWNERS_EXPERIMENTAL_MERGE_QUEUE_REPOSITORY_ID` | integer | unset | Positive GitHub repository ID for the same route. Both fields must match before ingress accepts candidate work. |
| `EXTRA_CODEOWNERS_EXPERIMENTAL_MERGE_QUEUE_RECHECK_SECONDS` | integer | `30` | Inclusive range `5` through `300`. Delay before rechecking a confirmed candidate pass in the opted-in repository. This is not a revocation deadline. |
| `EXTRA_CODEOWNERS_ALLOW_INSECURE_CHANGES` | boolean | `false` | When `true`, suppresses only the built-in non-delegable path list for every installation served by that process. It emits a startup warning and sets the insecure-mode metric to `1`. Organization-added guardrails and normal delegation matching still apply. |

Set the repository name and ID to enable the
[one-at-a-time merge queue](../how-to/test-merge-queue.md). The variable names
retain `EXPERIMENTAL` for compatibility with existing deployments. The target
branch must have one active merge queue rule: `ALLGREEN`, one build slot, and
exactly one PR per merge. The worker requires fewer than 100 effective branch
rules and a complete snapshot of at most 100 queue entries. Both responses
must fit within 64 KiB each.

## App setup settings

| Environment variable | Type | Default | Constraints and effect |
| --- | --- | --- | --- |
| `EXTRA_CODEOWNERS_SETUP_ENABLED` | boolean | `false` | Enables the GitHub App Manifest setup routes. Keep disabled after registration when they are not needed. In production, it may temporarily run without all three App credentials only when all three are absent; partial credentials still fail closed. |
| `EXTRA_CODEOWNERS_SETUP_STATE_SECRET` | secret string or null | null | HMAC key for short-lived setup state. Setup-mode startup requires at least 32 UTF-8 bytes. Use a value distinct from the webhook secret. |
| `EXTRA_CODEOWNERS_SETUP_STATE_TTL_SECONDS` | integer | `600` | Setup state lifetime in seconds; inclusive range `60` through `3600`. |

Do not place App private keys or webhook secrets in TOML committed to a repository. Runtime secrets belong in the deployment's secret manager.

During that credential-free bootstrap state, `/health/ready` reports
`setup_bootstrap: true` and admits the pod only to serve the setup routes. It
does not authenticate GitHub, accept webhooks, or evaluate pull requests.
After GitHub returns the credentials, disable setup, inject the complete
credential set, and restart the workload.

## Startup requirements

Production startup requires an HTTPS GitHub API URL. Outside the credential-free
setup flow, it also requires complete GitHub credentials and a webhook secret
of at least 32 bytes. Remote PostgreSQL verifies the server's certificate and
hostname unless you explicitly choose encryption only.

Setup mode requires an HTTPS public URL and a separate setup-state secret of
at least 32 bytes. See [Register a GitHub App](../how-to/register-app.md) for
the setup procedure.
