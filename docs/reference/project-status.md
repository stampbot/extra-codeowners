# Project status

Extra CODEOWNERS is a self-hosted App for GitHub.com. Deploy the
[latest stable release][latest-stable] and choose how to require the check.

## Enforcement modes {#production-enforcement-blocker}

[Direct merges][direct-runbook] use the required check on the pull request's
head commit. Use a fresh head for each pull request and don't carry a passing
head over to another target. GitHub attaches checks to commits, so two pull
requests that share a head can share the same result.

A [one-at-a-time merge queue][queue-runbook] checks GitHub's test merge for
admission and a separate candidate for the actual merge. It works with
organization-owned public repositories and private organization repositories
on GitHub Enterprise Cloud. Each deployment can enable candidate checks for
one repository. Configure one build slot, one pull request per merge, and
passing checks on every candidate. The repository
[chooses the merge method][method-adr].

In either mode, a check can stay green after someone dismisses an approval.
The App updates the result once it learns about the change. See the
[threat model][direct-limits] for the timing constraints and when to use
native review instead. Before suspending the App or removing its access,
[restore native review](../how-to/operate.md#suspend-or-uninstall-an-installation).

The [live validation results](../maintainers/live-validation.md) record
the releases and environments used to test these modes.

## Available surfaces

| Surface | Status |
| --- | --- |
| Source checkout | Available for development and evaluation |
| GitHub App Manifest registration | Implemented |
| Policy evaluation and Check Runs | Supports advisory and required checks; see [live validation results](../maintainers/live-validation.md) |
| GitHub release | Published automatically by successful `main` CI; an interrupted run may leave a draft until that run is retried |
| Container image | Signed and attested multi-platform image in GitHub Container Registry (GHCR) |
| Helm chart | Signed OCI chart in GHCR |
| Python wheel and source distribution | Signed and attested GitHub release assets; not published to the Python Package Index (PyPI) |
| Hosted service | Not available |
| `extra-codeowners-action` Marketplace Action | Not available |

Use the image and chart from the same release. Pin the image by digest. The
[deployment guide](../how-to/deploy.md) shows how to verify the artifacts
before installing them.

The [legacy image inventory](legacy-preview-inventory.md) records the 81
objects retained from before the immutable release pipeline.
[Issue #30][issue-30] holds the retention decision.

## Release behavior

A push to `main` must pass the required CI jobs before `Release` invokes the
reusable release workflow. It derives the next semantic version from
reachable Git tags, then builds the Python wheel, source distribution, Helm
chart, and native `amd64` and `arm64` images from that exact commit.

Branch concurrency uses `queue: max`, so a later `main` push cannot discard an
earlier run. GitHub may start queued runs out of commit order. If a descendant
run publishes first, the older run proves that the descendant release is on
`main`, complete, and immutable, then finishes without publishing duplicate
artifacts. One release may therefore contain more than one closely spaced
merge.

The two image jobs push content-addressed native images. The publisher validates
the reviewed OpenVEX statement against both raw inventories before it creates a
versioned image or immutable tag. It then joins the native images into one
multi-platform image and signs and attests the released artifacts. It publishes
the OCI chart and stages a draft GitHub release. The VEX release asset carries
a keyless attestation for that multi-platform digest. The job uploads the
release assets, publishes the release, and succeeds only when GitHub reports it
as immutable. That published immutable release is the completion record.
Rerunning the failed job in the original CI run keeps the same commit, reuses
matching immutable state, and refuses a collision.

Release-channel trailers provide an audited, portable promotion control:
`Release-Channel: alpha` starts the next semantic version as an alpha and
`Release-Channel: stable` promotes the current alpha base. On an existing
alpha line, an `alpha` trailer on a breaking-change commit starts the next
major alpha. Without a trailer, an alpha increments its numeric suffix and
stable releases use conventional commits to choose the bump. No release pull
request or version file is needed. See the
[contributor guide](https://github.com/stampbot/extra-codeowners/blob/main/CONTRIBUTING.md#choose-a-release-channel)
for the exact merge-message procedure.

Releases include signed, attested per-platform
[recipient notice bundles](recipient-notices.md) and
[source archives](source-archives.md) for CPython, installed Debian packages,
locked Python distributions, and reviewed wheel-native components. The
wheel-native archives include Cryptography's OpenSSL and Psycopg's libpq,
OpenSSL and OpenLDAP sources, with their existing build recipes. These are
version-matched archives, not proof of exact upstream binary build inputs.

### Raw container inventory

Each new release includes `distribution-inventory-amd64.json` and
`distribution-inventory-arm64.json`, plus a Sigstore bundle for each file. The
collector exports the exact native image filesystem without starting the
container. It records:

- installed Debian package status and available Debian copyright and
  shared-license entries
- the Debian distribution derived from the image's hashed canonical
  `/usr/lib/os-release` file
- Python distribution metadata and license-file entries
- embedded JSON SBOMs and native Python extension files.

For images containing CPython source metadata, the inventory also identifies
the interpreter version, the source URL and SHA-256 declared by the pinned
base image, and the matching runtime license. The notice bundle preserves the
metadata and license. The source archive adds incorporated-software notices
and source for the reviewed earlier pip layer.

Regular files are hashed. Filesystem links are recorded as links rather than
followed.

The inventory names the exact platform digest from `digest-amd64.txt` or
`digest-arm64.txt`. The release workflow attests and signs each inventory, then
checks that binding again when it verifies an existing release.

When a reviewed OpenVEX statement is present, the publisher accepts it only if
its product URLs match the pair of signed inventories, including the Debian
distribution for Debian package URLs. The resulting release asset is signed and
attached to the multi-platform image digest. It records the reviewed conclusion
for that image; it does not replace the raw scanner report.

This is raw review evidence. The release workflow uses it to construct and
verify the accompanying [recipient notice bundle](recipient-notices.md), while
keeping missing declared license files visible. Neither artifact decides
whether package metadata, bundled material, or source availability satisfies a
redistribution obligation. The
[source and notice receipt](../maintainers/evidence/2026-11-23-alpha107-source-and-notices.md)
records the checks on both platforms.

## Release-evidence limits

The release pipeline produces BuildKit software bills of materials, raw
container inventories, provenance, signatures, attestations, and vulnerability
reports. None of those artifacts alone proves every open-source redistribution
duty. The project also needs recurring scans of already-published digests
because a clean release-day scan cannot see tomorrow's disclosure.
[Remaining work](#remaining-work) lists the tracking issues.

The release gate checks for changes to captured third-party records on both
platforms. The [wheel-native catalogs](native-components.md) link those
libraries to their sources. Use the raw and VEX-applied reports to review
findings on the bundled libraries separately from the image gate result.

## Planned distributions

The self-hosted GitHub App comes first. A packaged Marketplace Action and a
hosted service are separate roadmap items, with no availability date.

## Remaining work {#remaining-work}

Other pages describe current limits and link here for open work. The closed
[provider verification issue][issue-1] records the tested GitHub behavior;
the [enforcement modes](#production-enforcement-blocker) describe
where those tests apply.

### Hardening and verification

- [Issue #302][issue-302]: investigate repeated invalidation retries when a
  commit lookup returns HTTP 422. Preserve authorization fences while checking
  whether the work is obsolete, temporarily unavailable, or affected by access
  loss.
- [Issue #22][issue-22]: rescan published image digests for newly disclosed
  vulnerabilities.
- [Issue #341][issue-341]: assess the Psycopg wheel update, including its
  bundled OpenSSL fixes and new source bindings.
- [Issue #24][issue-24]: harden the `stampbot` organization's identity and
  new-repository defaults.
- [Issue #10][issue-10]: enroll in the OpenSSF Best Practices program.
- Requirement test coverage remains partial. XCO-011 in the
  [threat model](../explanation/threat-model.md#invariants) has tests for logs
  and selected request/cache metrics and trace attributes, but complete
  coverage of check output and audit details is not established. The
  evaluator's repeatability and adapter-import tests cover approved and
  denied fixtures, not every possible policy. Mocked check-publication tests
  assert the head and App selection; they don't prove GitHub's merge behavior.
  A referenced ID is not proof of every part of an invariant.

### Evaluation and adoption

- [Issue #76][issue-76]: run a disposable, non-required evaluation beta.
- [Issue #34][issue-34]: require the check on this repository, with Stampbot
  as the approving App.

### Roadmap

- [Issue #4][issue-4]: support parallel candidate builds and grouped merges.
- [Issue #2][issue-2]: publish the `extra-codeowners-action` Marketplace
  Action.
- [Issue #5][issue-5]: design the hosted service's security and operating
  model.
- [Issue #3][issue-3]: add a supported Google Cloud reference deployment.
- [Issue #124][issue-124]: support Redis as a second state-store backend.
- [Issue #7][issue-7]: design the App icon and project identity.

Update this page whenever an availability or safety claim changes, or an issue
on this list opens or closes.

[latest-stable]: https://github.com/stampbot/extra-codeowners/releases/latest
[issue-1]: https://github.com/stampbot/extra-codeowners/issues/1
[issue-2]: https://github.com/stampbot/extra-codeowners/issues/2
[issue-3]: https://github.com/stampbot/extra-codeowners/issues/3
[issue-4]: https://github.com/stampbot/extra-codeowners/issues/4
[issue-5]: https://github.com/stampbot/extra-codeowners/issues/5
[issue-7]: https://github.com/stampbot/extra-codeowners/issues/7
[issue-10]: https://github.com/stampbot/extra-codeowners/issues/10
[issue-341]: https://github.com/stampbot/extra-codeowners/issues/341
[issue-22]: https://github.com/stampbot/extra-codeowners/issues/22
[issue-24]: https://github.com/stampbot/extra-codeowners/issues/24
[issue-30]: https://github.com/stampbot/extra-codeowners/issues/30
[issue-34]: https://github.com/stampbot/extra-codeowners/issues/34
[issue-76]: https://github.com/stampbot/extra-codeowners/issues/76
[issue-124]: https://github.com/stampbot/extra-codeowners/issues/124
[issue-302]: https://github.com/stampbot/extra-codeowners/issues/302
[method-adr]: ../explanation/adrs/2026-11-28-verify-candidates-without-choosing-merge-method.md
[queue-runbook]: ../how-to/test-merge-queue.md
[direct-runbook]: ../how-to/prepare-repository-rules.md
[direct-limits]: ../explanation/threat-model.md#required-checks-without-a-merge-queue
