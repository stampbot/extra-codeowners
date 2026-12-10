# Runtime vulnerability review

## Python 3.14.11 runtime: December 9, 2026 UTC

The pinned base moves from Python 3.14.10 to 3.14.11. The earlier digest
stopped passing the image gate because Debian had published fixes for High
glibc and OpenSSL findings that its packages didn't contain. The new digest
was built on December 8 and identifies itself as Debian 13.8. The Dockerfile
still doesn't upgrade operating-system packages at build time.

Both architectures install the same versions of the packages below. No other
package changed, and no Debian copyright or notice file changed.

| Package | 3.14.10 base | 3.14.11 base |
| --- | --- | --- |
| `apt`, `libapt-pkg7.0` | `3.0.3` | `3.0.4` |
| `base-files` | `13.8+deb13u7` | `13.8+deb13u8` |
| `libc6`, `libc-bin` | `2.41-12+deb13u4` | `2.41-12+deb13u6` |
| `libssl3t64`, `openssl`, `openssl-provider-legacy` | `3.5.7-1~deb13u3` | `3.5.10-1~deb13u1` |
| `libzstd1` | `1.5.7+dfsg-1` | `1.5.7+dfsg-1+deb13u1` |
| `tzdata` | `2026e-0+deb13u1` | `2026f-0+deb13u1` |
| `zlib1g` | `1:1.3.dfsg+really1.3.1-1+b1` | `1:1.3.dfsg+really1.3.1-1+deb13u1` |

Eleven High findings blocked the old base, and none needs a Debian
statement. Two were in glibc: CVE-2026-84243 and CVE-2026-136270. Nine were
in OpenSSL: CVE-2026-84786, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692,
CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-121482 and
CVE-2026-124709. The scanner's Debian data gives the installed versions as
their fixes, so it no longer reports them for the Debian packages. The nine
OpenSSL findings keep their `not_affected` statements for the wheel-bundled
copies.

### Superseded packages in earlier layers

The base image applies three of these updates in its own later layers. On
both architectures its first layer still contains glibc `2.41-12+deb13u5`,
OpenSSL `3.5.9-1~deb13u1` and libzstd `1.5.7+dfsg-1`. Its second layer
upgrades OpenSSL, and its third upgrades glibc and libzstd.

The later files replace the earlier ones in the merged filesystem, so a
running container loads only the fixed libraries. The image gate, the
inventories and every statement here describe that merged filesystem. A
scanner that reads each layer separately would still report the superseded
copies, and everyone who pulls the image receives them.

The release's Debian source bundle covers installed packages only. It has no
source for those three superseded versions, and this review doesn't close
that gap. A rebuilt base whose first layer already has the fixes would.

### Debian statements

Every Debian package URL now names `distro=debian-13.8`, because Grype
matches on the full version from the image's `os-release` file. Each of the
30 Debian statements therefore carries a December 9 timestamp.

Eighteen statements cover packages whose versions didn't change: PCRE2,
SQLite, `perl-base` and gzip. Their status and package versions are the
same. Each note keeps its earlier text and adds the recheck.

Four reachability exclusions become `fixed`, because the packages they
described are now patched:

| Finding | Package | Fixed in | Installed |
| --- | --- | --- | --- |
| [CVE-2026-109518][dec-apt] | `apt`, `libapt-pkg7.0` | `3.0.4` | `3.0.4` |
| [CVE-2026-85091][dec-zlib] | `zlib1g` | `1:1.3.dfsg+really1.3.1-1+deb13u1` | same |
| [CVE-2026-19499][glibc-monetary] | `libc6`, `libc-bin` | `2.41-12+deb13u5` | `2.41-12+deb13u6` |
| [CVE-2026-5435][glibc-resolver-debug] | `libc6`, `libc-bin` | `2.41-12+deb13u5` | `2.41-12+deb13u6` |

Eight statements that were already `fixed` now name the newer glibc and
OpenSSL packages. They cover CVE-2026-5450 and CVE-2026-5928 in glibc, and
CVE-2026-54873, CVE-2026-63073, CVE-2026-72897, CVE-2026-75803,
CVE-2026-84782 and CVE-2026-84784 in OpenSSL.

Two sources support each of these twelve claims. The first is the Debian
changelog of the installed source package, read from Debian Snapshot: apt
`3.0.4`, glibc `2.41-12+deb13u6`, openssl `3.5.10-1~deb13u1` and zlib
`1:1.3.dfsg+really1.3.1-1+deb13u1`. Each changelog names the fix. The second
is the scanner's Debian data, built on 2026-12-09T06:24:53Z, which gives a
fixed version no later than the installed one. The slim image removes
package changelogs, so the image can't confirm a fix by itself.

The [glibc caller record](glibc-format-callers.json) and the earlier APT and
zlib reviews stay as history. No current claim depends on them.

### The removed zlib statement

The `not_affected` statement for CVE-2026-76844 is removed, not carried
forward. It named the old `zlib1g` version, so it could no longer match.
Debian's `+deb13u1` changelog records fixes for CVE-2026-27171 and
CVE-2026-85091 but doesn't mention this finding, so there is no evidence for
`fixed`. The scanner's December 9 data has no Debian 13 record for it and
reports nothing against the new package, so there is no finding to assess
either.

If the scanner reports it again for this package as a fixable High or
Critical finding, the gate stops the build and the finding needs a fresh
review. A report with no Debian fix, or below High, shows only in the raw
inventory. The service's use of zlib is the same as in the
[November 10 review](#zlib-gzip-file-writers-november-10-2026-utc): the
discovery cache calls `zlib.compress` and `decompressobj` on bounded
in-memory bodies.

### CPython

[CVE-2026-119170][dec-fips] becomes `fixed` for `pkg:generic/python@3.14.11`.
The scanner's NVD record limits the finding to 3.14.10. `Misc/NEWS` in the
3.14.11 source archive lists the fix under gh-160923 and says only 3.14.10
was affected. That archive matches the SHA-256 the base image records for
its interpreter. The [FIPS probe](cpython-fips-2026-119170.json) describes
the 3.14.10 interpreter and stays as history. This is an interpreter fix,
not a FIPS compliance claim.

The 29 statements for the wheel-bundled OpenSSL 3.5.9 and 4.0.3 copies are
unchanged. The base update doesn't touch `uv.lock`, so both wheels and
their native files are the same.

### Source evidence

The release collects the CPython source archive and reviewed notices from
it, so the new archive needed the same review. Every indexed notice file is
byte-identical to its 3.14.10 counterpart: Expat's `COPYING`, the HACL*
sources, both libmpdec files and `Doc/license.rst`. Expat moves from 2.9.0
to 2.11.0. The HACL* revision and libmpdec 2.5.1 are unchanged. The
generated build configuration in both images selects the two BLAKE2 SIMD
objects on amd64 and neither on arm64, as before.

CPython 3.14.11 bundles pip 26.3. The wheel in each platform's base layer
has the same SHA-256 as the copy in the CPython archive and the wheel PyPI
publishes. `tools/release_sources.py` records these values beside the
3.14.10 ones, which published releases still need.

### Checks

Both architectures were built from the new digest and scanned with Grype
v0.118.0 and the December 9 database. The gate passed on both: no fixable
High or Critical finding remains. The fixable findings left are Medium or
lower, in CPython and in the `passwd` and `login.defs` packages.

Each raw report still lists 183 package and CVE pairs. 57 are High, covering
16 CVEs. The scanner's Debian data marks all 57 `wont-fix`, so the gate
doesn't count them. They include CVE-2026-146837 and CVE-2026-146838 in
glibc.

The local builds took uv 0.13.4 from its PyPI wheel, because the review
environment couldn't pull the build stage's image. CI builds the committed
Dockerfile and compares its inventory with the two baselines this change
updates. A script rewrote the statements from the reviewed findings;
Vexcalibur wasn't used for this revision. The bind command sets the
document's `tooling` field, which still names it.

These statements describe the two published architectures of this base
digest. They don't cover a rebuilt base, a later package update, or programs
an operator adds to the container.

[dec-apt]: https://security-tracker.debian.org/tracker/CVE-2026-109518
[dec-zlib]: https://security-tracker.debian.org/tracker/CVE-2026-85091
[dec-fips]: https://mail.python.org/archives/list/security-announce@python.org/thread/PXVTTOBPUMFJSSUXN6XCS7FC5DZOSZXK/

## Remaining November OpenSSL matches: November 27, 2026 UTC

The [alpha.122 rescan][nov27-rescan] left five matches across the two
wheel-bundled OpenSSL copies. The libraries are still present and unpatched.
The new statements cover the default service on Linux amd64 and arm64.

Two advisories, [CVE-2026-88823][nov10] and [CVE-2026-95692][nov10],
require AES-GCM-SIV. Libpq connects as a stream-TLS client. The cipher
tables in [OpenSSL 3.5.9][tls35] and [4.0.3][tls40] don't offer AES-GCM-SIV.
The App only uses the Cryptography copy to load its configured RSA key and
sign RS256 tokens. It doesn't use the library's symmetric cipher API.

[CVE-2026-121481][nov-base64] requires passing nearly 2 GiB to OpenSSL's
Base64 encoder. JWT assembly uses Python's Base64 encoder for small token
fields. The service doesn't send request or GitHub response bodies through
the native encoder. The [native caller receipt](native-november-callers.json)
binds both copies to the locked wheel payloads.

The approval and release changes in this review add no cipher, key-loading
or native Base64 call site. These exclusions don't apply to operator commands,
custom providers, or other native callers.

[nov27-rescan]: https://github.com/stampbot/extra-codeowners/actions/runs/45972016310
[tls35]: https://github.com/openssl/openssl/blob/openssl-3.5.9/ssl/s3_lib.c
[tls40]: https://github.com/openssl/openssl/blob/openssl-4.0.3/ssl/s3_lib.c

## Candidate rechecks: November 23, 2026 UTC

The candidate timer reuses the GitHub client, policy evaluation, and
SQLAlchemy queue operations. The migration adds a nullable row field and
an index. It adds no native caller, FTS, package upgrade, or transport
change. The vulnerability statements and dates are unchanged; only the
reviewed runtime binding advances.

## Experimental queue rule reads: November 23, 2026 UTC

The candidate worker now reads effective branch rules using the existing
GitHub HTTPS client and read-only queue token. Both the REST response and
the GraphQL entry list go through the existing bounded JSON parser. The
change adds no native caller, TLS setting, package, or image input. The
existing vulnerability assessments and their dates are unchanged; only the
reviewed runtime binding advances.

## November OpenSSL findings in alpha.111

The [alpha.111 native rescan](https://github.com/stampbot/extra-codeowners/actions/runs/45177432863)
reported 25 library/CVE matches on each architecture. The raw reports keep
all of them. This review records 20 `not_affected` pairs across the two
wheel-bundled copies, OpenSSL 3.5.9 and 4.0.3.

The [caller receipt](native-november-callers.json) ties the review to the
published image and inventory hashes. For each architecture, 17 native
files from the locked wheels matched the signed inventory by byte count
and SHA-256. We compared the caller imports with the version-matched
Psycopg, Cryptography, and OpenSSL source. An absent symbol supports that
review; it isn't proof by itself.

The app serves webhooks over HTTP and uses the static Cryptography copy
to load its configured RSA key and sign GitHub App tokens. Libpq uses
standard stream TLS as a client. HTTPS requests from the Python client
use the interpreter's separate TLS stack. The reviewed pairs require
the following paths:

| Findings | Required path outside the reviewed service |
| --- | --- |
| [CVE-2026-107494][nov-quic-queue], [CVE-2026-124709][nov17], [CVE-2026-88822][nov10], [CVE-2026-95691][nov10] | An OpenSSL QUIC connection |
| [CVE-2026-95690][nov-dtls] | DTLS handshake processing |
| [CVE-2026-107496][nov10], [CVE-2026-121482][nov-cms] | CMS encryption or CMS/PKCS#7 SignedData verification |
| [CVE-2026-84786][nov-dane] | A TLS client that explicitly enables DANE |
| [CVE-2026-35190][nov17] | A TLS server context with the Suite B certificate flag |
| [CVE-2026-107493][nov17] | A PEM reader that appends to a preexisting X.509 stack |

For the last finding, both retained OpenSSL file-lookup implementations
pass a null stack to the affected reader. Cryptography uses its Rust PEM
parser for the configured private key. This isn't an exclusion for TLS
certificate parsing in general.

That review left five pairs without an exclusion: [CVE-2026-88823][nov10] and
[CVE-2026-95692][nov10] on both copies, and [CVE-2026-121481][nov-base64]
on 4.0.3. The review does not establish their reachability.
The libraries remain present and unpatched. The assessment covers the
default service only, not custom TLS providers, operator commands, or
arbitrary native code. It makes no claim about Debian or CPython.

[nov10]: https://openssl-library.org/news/secadv/20261110.txt
[nov17]: https://openssl-library.org/news/secadv/20261117.txt
[nov-quic-queue]: https://www.cve.org/CVERecord?id=CVE-2026-107494
[nov-dtls]: https://www.cve.org/CVERecord?id=CVE-2026-95690
[nov-cms]: https://www.cve.org/CVERecord?id=CVE-2026-121482
[nov-dane]: https://www.cve.org/CVERecord?id=CVE-2026-84786
[nov-base64]: https://www.cve.org/CVERecord?id=CVE-2026-121481

## Cryptography's OpenSSL update: November 23, 2026 UTC

Cryptography 50.0.2 ships OpenSSL 4.0.3 in both locked Linux wheels. The
wheel and source hashes match the upstream build and their PyPI publishing
attestations. The extension contains OpenSSL 4.0.3 and doesn't load a separate
OpenSSL library. Each platform's wheel and compiled extension have a
different hash, so the release checks them separately.

The new `fixed` statements cover [CVE-2026-35189](https://openssl-library.org/news/secadv/20260929.txt)
and [CVE-2026-75803](https://openssl-library.org/news/secadv/20260825.txt) on
this OpenSSL copy. OpenSSL fixed them in 4.0.3 and 4.0.2, respectively.
Vexcalibur formatted the statements from the upstream advisories. The prior
4.0.1 exclusions and unresolved entries stay with the releases that shipped
that version; they don't apply to the new wheel.

The application still loads its configured RSA key and uses it to sign
short-lived GitHub App tokens. Database TLS, the Dockerfile, and the separate
Psycopg, Debian and CPython assessments are unchanged. The
[November advisory](https://openssl-library.org/news/secadv/20261117.txt)
covers fixes after 4.0.3 and 3.5.9. Those findings remain visible.
See [#344](https://github.com/stampbot/extra-codeowners/issues/344) for the
wheel, source, and runtime checks.

## Psycopg's OpenSSL update: November 23, 2026 UTC

Psycopg Binary 3.3.9 bundles OpenSSL 3.5.9 on amd64 and arm64. Both locked
wheel hashes match the files from the upstream build of the signed 3.3.9
source tag. The amd64 PostgreSQL tests connected over TLS 1.3 with the binary
driver and covered migration and recovery.

Two `fixed` statements name the bundled 3.5.9 component. OpenSSL documents
the fixes for [CVE-2026-35189](https://openssl-library.org/news/secadv/20260929.txt)
in 3.5.9 and [CVE-2026-75803](https://openssl-library.org/news/secadv/20260825.txt)
in 3.5.8. Vexcalibur formatted those two findings offline. The application
still processes certificates on database TLS connections. The statements
don't rely on a claim that this code is unreachable.

The alpha.110 statement doesn't list the 3.5.4 component or carry its
exclusions over to the new wheel. At that release, Cryptography still shipped
4.0.1 and the two findings above remained under investigation for that copy.
Debian and CPython kept their own statements. Neither Psycopg wheel
imports the reviewed glibc formatting, resolver-debug or zlib gzip-writer
functions. The application, TLS settings and Dockerfile are unchanged.

The [source-archive reference](../../docs/reference/source-archives.md#psycopgs-custom-library-sources)
describes the wheel's new native source recipes. See
[#341](https://github.com/stampbot/extra-codeowners/issues/341) for the build
and library evidence.

## glibc formatting paths: November 22, 2026 UTC

[CVE-2026-19499][glibc-monetary] affects the monetary formatting functions
`strfmon` and `strfmon_l`. Neither platform's runtime imports them. In the
retained glibc source, those entry points and their long-double compatibility
wrappers call the affected formatter; the ordinary numeric `printf` path
doesn't. CPython's `locale.currency` formats its result in Python.

[CVE-2026-5435][glibc-resolver-debug] affects the deprecated DNS debug printers.
The retained glibc source shows that `p_query` and `fp_query` forward to
`fp_nquery`, which uses `ns_sprintrr` and `ns_sprintrrf` to display records.
The ordinary resolver path doesn't call those printers. Neither platform's
runtime imports the printers or the forwarding APIs.

The [caller receipt](glibc-format-callers.json) identifies both alpha.99
platform images, the glibc source archives, and the libraries that define
these functions. Static symbol results alone don't establish reachability.
The service has no API for calling arbitrary native functions. Its Psycopg
fallback bindings resolve the libpq API, not glibc formatting symbols.

Two `not_affected` statements cover the shipped service and the exact
Debian `libc6` and `libc-bin` versions on amd64 and arm64. The packages are
present and unpatched. The review excludes other builds, operator-run
commands, custom native extensions, and code run after compromise.
Debian lists the fix in `2.41-12+deb13u5`; the upstream Python image
available for this review still shipped `2.41-12+deb13u4`.

[glibc-monetary]: https://security-tracker.debian.org/tracker/CVE-2026-19499
[glibc-resolver-debug]: https://security-tracker.debian.org/tracker/CVE-2026-5435

## OpenTelemetry patch review: November 14, 2026 UTC

The lock updates OpenTelemetry API and SDK from 1.45.1 to 1.45.2 and semantic
conventions from 0.66b1 to 0.66b2. The API patch bounds `traceparent` parsing
and changes its regular expression; upstream identifies 1.45.2 as the fix for
[CVE-2026-126360](https://github.com/open-telemetry/opentelemetry-python/security/advisories/GHSA-mf5v-w3w3-f6cg).

Webhook ingress creates a local root span without extracting incoming trace
context. Its regression test rejects any call to the affected propagator,
including signed JSON metadata and an oversized carrier containing a newline.
The SDK patch also adds metric cardinality limits. This service uses the SDK
for traces and `prometheus_client` for metrics, not the changed SDK metric
aggregation path. The exporter version and application call sites are unchanged.

The dependency update changes no native-library identity, source recipe,
Dockerfile, base digest, TLS setting or cryptographic caller. All 89 existing
VEX statement objects and dates remain unchanged; the runtime binding records
the reviewed lock. No new vulnerability exclusion is added for this patch.

## Repository team-grant routing: November 12, 2026 UTC

The parser can scope a signed repository access grant after checking ordinary
Python dictionaries, integer identities, names and owning-organization fields.
Ambiguous context still produces installation-wide authority work. The delivery
transaction also records the typed installation and routed repository in
existing columns; it retains no raw payload. Evaluation and current GitHub
membership checks use the existing paths. There is no new input format,
dependency, native entrypoint, subprocess, TLS setting, Dockerfile, base digest,
lock or source recipe. All 89 vulnerability statements and assessment dates
remain unchanged; only the reviewed runtime binding advances.

## Reconciler shutdown cleanup: November 12, 2026 UTC

The run loop now releases its own leadership lease after cooperative shutdown
drains discovery and the heartbeat. The delete uses the existing owner-fenced
SQLAlchemy method. Normal attempts retain the lease; forced cancellation keeps
the expiry fallback rather than racing an unfinished database operation.
Cleanup adds no GitHub request, dependency, native entrypoint, TLS setting,
subprocess or input format. The Dockerfile, base digest, lock and source
recipes are unchanged. All 89 vulnerability statements and assessment dates
remain unchanged; only the reviewed runtime binding advances.

## Bounded reconciliation readers: November 12, 2026 UTC

Reconciliation now overlaps bounded read-only GitHub discovery streams while
one consumer commits queue and cursor progress in order. Short continuations
retain advisory completed-repository identities; expiry, scope changes and
lost election discard them. The change adds asyncio tasks and local sets, not
a new dependency, subprocess, native entrypoint, compression or TLS setting.
App signing and database connections keep their existing call paths.
Readers persist observed provider limits through the existing backpressure
transaction even when their other work is cancelled. Expiring permission to
skip a read is separate from cycle coverage, which cannot authorize a check.
The runtime client also reads the existing shared provider circuit before each
physical request. An active circuit defers the request without another HTTP
call, quota debit or renewal. This adds a database read, not a new TLS caller.

All 89 statement contents and assessment dates remain unchanged, including the
default non-FIPS CPython scope below. The Dockerfile, base digest, dependency
lock, native identities and source recipes are unchanged. Only the reviewed
runtime binding advances; concurrency does not establish a new vulnerability
exclusion or complete the separate native-library investigation.

## CPython FIPS assessment and base rechecks: November 12, 2026 UTC

[CVE-2026-119170](https://mail.python.org/archives/list/security-announce@python.org/thread/PXVTTOBPUMFJSSUXN6XCS7FC5DZOSZXK/)
affects CPython 3.14.10's handling of `hashlib` in FIPS mode. The upstream
fix corrects the OpenSSL property selection for the `usedforsecurity` flag.
The shipped service does not enable FIPS mode or rely on that flag for a FIPS
security boundary. Native probes on amd64 and arm64 both report FIPS mode
disabled and no FIPS provider module. The [versioned evidence](cpython-fips-2026-119170.json)
records the pinned base and interpreter source identity.

One new `not_affected` statement covers `pkg:generic/python@3.14.10` in the
default shipped service only. CPython remains present and unpatched. Custom
OpenSSL providers or configuration, FIPS-enabled deployments, other builds,
operator commands, plugins and execution after compromise are outside this
assessment. This is not a FIPS compliance claim. Vexcalibur 1.1.1 formatted
the new finding offline; all 88 earlier statement contents and dates remain
unchanged. The publisher now binds this interpreter URL to matching version,
official source URL and SHA-256 in both platform inventories.

The base-recheck change compares fresh authorization inputs with a prior
successful audit before keeping a check green. It adds bounded hashing,
existing GitHub reads and database operations, not a dependency, subprocess,
FFI, compression or TLS path. None of the previous exclusions gains a new
caller. The Dockerfile, base digest and dependency lock are unchanged. The
runtime binding advances after review of these code changes.

## Native protocol review: November 13, 2026 UTC

Six more assessments cover both native OpenSSL identities, 3.5.4 and 4.0.1.
The [September 29 advisory](https://openssl-library.org/news/secadv/20260929.txt)
requires protocol paths that these callers do not use:

| CVE | Required path absent from the reviewed service |
| --- | --- |
| CVE-2026-84782 | DTLS handshake retransmission |
| CVE-2026-35191 | QUIC server address-validation accounting |
| CVE-2026-42772 | QUIC stream reassembly |
| CVE-2026-54873 | QUIC packet retention |
| CVE-2026-75804 | QUIC connection flow control |
| CVE-2026-72897 | A mid-handshake TLS server context switch |

Libpq 18.0 creates an `SSLv23_method` context and calls `SSL_connect` as a
client. OpenSSL 3.5.4 defines that method as the stream-TLS `TLS_method`, not
a DTLS or QUIC method. The review read 33 libpq C/header files from each
platform's authenticated source bundle. Cryptography handles the configured
RSA App key and fixed RS256 signing; the shipped Uvicorn command serves HTTP
without native TLS settings. The
[caller receipt](native-protocol-callers.json) records the source hashes and
call sites. Name searches and the existing native import table support the
source review; neither is a whole-program proof on its own.
The runtime binding records this caller receipt's bytes. Adding, changing,
removing or linking that file requires another review.

These statements use `vulnerable_code_not_in_execute_path`. The libraries
remain present and unpatched. They cover the shipped Linux amd64/arm64
service, not operator commands, custom FFI, plugins, other builds or execution
after compromise. They do not extend an exclusion to ordinary TLS client or
certificate processing: CVE-2026-35189 and CVE-2026-75803 remain under
investigation. No dependency, Dockerfile or application input changed. Earlier
Debian, CPython and native assessments keep their contents and dates.
Vexcalibur 1.1.1 formatted these twelve product/CVE findings offline; it did
not decide reachability.

The November 13 comparison used Grype 0.118.0 and one database built at
15:40:34 UTC that day. On each architecture, the raw native report retained
82 product/CVE matches. VEX version 32 left 69 visible; version 33 left 57,
with exactly twelve additional exclusions attributed to VEX. All
earlier exclusions remained, and no fix, severity or project-ignore filter
removed a native finding. These are scans of the authenticated alpha.88
catalogs, whose native identities remain unchanged in the reviewed runtime;
they are not observations of a newly published release. Complete native
coverage remains open in issue #18.
The later binding-only revision adds the caller receipt to the reviewed
inputs without changing those statement objects or their assessment dates.

## Additional CMS/CMP review: November 11, 2026 UTC

Four more assessments use the source and caller evidence from the initial
intake below. They cover both bundled OpenSSL 3.5.4 and 4.0.1:

| CVE | Affected path not used by this service |
| --- | --- |
| [CVE-2026-63072](https://openssl-library.org/news/secadv/20260825.txt) | CMS decryption and key unwrapping |
| [CVE-2026-63074](https://openssl-library.org/news/secadv/20260825.txt) | Reused CMP server context |
| [CVE-2026-63076](https://openssl-library.org/news/secadv/20260825.txt) | CMP password-protection verification |
| [CVE-2026-75805](https://openssl-library.org/news/secadv/20260929.txt) | CMP CSR-based certificate revocation |

The App handles its configured RSA key and RS256 signing through Cryptography,
and database TLS through libpq. It doesn't parse CMS messages, serve CMP or
act as a CMP client. The existing entrypoint review and hashed Psycopg caller
table support that scope; import absence alone is not the proof. The CMS
assessment concerns the caller's unwrap-buffer allocation, not a blanket
exemption for AES key wrapping or other cipher uses.

These four CVEs add eight assessed product pairs, for eight native assessments
covering 13 pairs in total. The other 51 statements cover 69 pairs as
`under_investigation`; TLS and certificate-processing candidates remain there.
No app code, dependency, Dockerfile, base digest or caller table changed.
Earlier 29 package statements and four native assessments keep their contents
and dates. Vexcalibur 1.1.1 formatted the new local findings offline.

The libraries remain present and unpatched. These statements cover the shipped
amd64/arm64 service, not operator commands, plugins, custom FFI, other builds
or execution after compromise. This reachability review doesn't establish
scanner coverage or completeness of notices or source archives.

## Wheel-native OpenSSL intake: November 11, 2026 UTC

The independently verified alpha.83 catalogs received a separate offline Grype
scan on both architectures. Each raw report contains 82 OpenSSL product/CVE
pairs: 57 for Psycopg's OpenSSL 3.5.4 and 25 for Cryptography's OpenSSL 4.0.1.
They represent 59 distinct CVEs. The database was built at
2026-11-10T06:21:20Z; later disclosures are not established to be covered.
Generated CPE identities are matching leads, not authoritative binary evidence.

Four assessments are `not_affected` within this service's reviewed execution
and platform scope:

| CVE | Native product | Reason |
| --- | --- | --- |
| [CVE-2025-15467](https://openssl-library.org/news/secadv/20260127.txt) | OpenSSL 3.5.4 | The service does not parse CMS/PKCS#7 messages. |
| [CVE-2026-34182](https://openssl-library.org/news/secadv/20260609.txt) | OpenSSL 3.5.4 | It does not decrypt CMS AuthEnvelopedData. |
| [CVE-2026-63073](https://openssl-library.org/news/secadv/20260825.txt) | OpenSSL 3.5.4 and 4.0.1 | Neither use is a CMP client. |
| [CVE-2026-31789](https://openssl-library.org/news/secadv/20260407.txt) | OpenSSL 3.5.4 | The required 32-bit platform is absent. |

The source review covers the Python entrypoints, routes, App-key loading,
RS256 JWT signing and isolated libpq connection setup. Cryptography handles
the configured RSA key and App-JWT signing; it is not used as a CMP client.
Psycopg's libpq uses the TLS client APIs, not CMS or CMP message processing.
JSON webhooks are not passed to a CMS parser. No service subprocess or custom
FFI path was found.

Both locked Psycopg 3.3.4 wheels were checked by size and SHA-256, then their
17 amd64 and 18 arm64 native files were matched to the signed inventories.
Every inspected file is ELF64 with its expected machine type. None imports
CMS or CMP symbols; libpq does import `SSL_connect` and certificate APIs.
The [caller table](native-openssl-callers.json) retains that static evidence.
Import absence supports the source review; it is not proof that every internal
library function is unreachable. ARM64 was inspected statically, not executed.

Vexcalibur 1.1.1 formatted the local findings offline. The four assessments
address five of the 82 product/CVE pairs. The remaining 55 statements, covering
77 pairs, stay `under_investigation`, including CVE-2026-35189 and
CVE-2026-75803. In particular, `sslmode=require` is not a reason to exclude
certificate-processing bugs. Neither a private database nor disabled trust
validation proves that its TLS parser is unreachable.

Generic native PURLs now have to match reviewed source identities on both
platforms using the release lock, wheel-SBOM hashes and applicable native-file
bindings. The runtime review binding includes those source recipes and the
caller table. Existing 29 statement contents and assessment dates are retained;
a CVE can be fixed in Debian while its bundled copy has a different status.

The Dockerfile, base digest, lock and application code are unchanged. The
libraries remain present and unpatched. These conclusions do not cover
operator commands, plugins, custom FFI, other builds or execution after
compromise. The native reports remain separate from the blocking image scan.
RPM advisory context, complete native coverage, notices, and source adequacy
remain in
[issue #18](https://github.com/stampbot/extra-codeowners/issues/18).

## Installation retry cadence: November 11, 2026 UTC

The reconciler now tracks process-local polling deadlines and cycle membership.
It can wake earlier for a deferred installation while leaving healthy ones at
their normal interval. A cold leader can repeat discovery, but every physical
request still passes the existing authentication, quota and backpressure checks.
The shared lease and durable repository/pull cursors are unchanged.

This changes when existing API and database operations run, not their TLS,
compression or native-library paths. It adds no dependency, subprocess, FFI or
package-management entry point. Image and locked package versions are unchanged.
The 26 fixed statements and the APT and two zlib gzip-file writer exclusions
retain their existing scope and assessment dates. All 29 statement contents are
unchanged; only their reviewed runtime binding advances. No exclusion is added
for wheel-bundled OpenSSL or the separate certificate-processing investigation.

## Quota-header diagnostics: November 10, 2026 UTC

Quota-header parsing now returns a fixed rejection reason alongside its
existing result. The accepted ranges, resource check and reset-time boundary
are unchanged. Request spans record that reason without recording header
values. Rejected observations still cannot replace the shared quota balance;
HTTP 401 retains its existing early exclusion.
The latest-response state replaces earlier retry observations; this changes
diagnostic metadata, not the retry sequence or its quota effects.

This adds no request, dependency, SQL statement, TLS change, native-library
entry point, subprocess or compression path. The 26 fixed-package assessments
still name the same versions; the APT and two zlib gzip-file writer exclusions
retain their existing reachability limits. All 29 statement contents and
assessment dates are unchanged. Only the reviewed runtime binding advances.

## Budget deferral diagnostics: November 10, 2026 UTC

Budget exceptions now classify three existing admission branches with fixed
reason strings. The request span records the reason before it ends, and the
existing reconciliation/authority log events include it. Admission balances,
transactions, delays, queue behavior and GitHub requests are unchanged.

This adds Python string validation and existing trace/log attributes, not a
subprocess, native-library entry point, compression operation or TLS setting.
Dependencies and image inputs are unchanged. All 29 statement contents and
assessment dates are retained; only the reviewed runtime binding advances.
The APT and zlib gzip-file writer exclusions keep their existing scope and
limits, and fixed-package statements still identify the same package versions.

## zlib gzip-file writers: November 10, 2026 UTC

[CVE-2026-76844](https://security-tracker.debian.org/tracker/CVE-2026-76844)
and [CVE-2026-85091](https://security-tracker.debian.org/tracker/CVE-2026-85091)
concern stale input buffers in zlib's C `gz*` file-writer interface after a
write error or non-blocking stall. Debian reports the installed `zlib1g`
`1:1.3.dfsg+really1.3.1-1+b1` as vulnerable. This assessment doesn't dispute that
classification or claim the package is patched.

The discovery cache uses Python `zlib.compress` and `decompressobj` on bounded
in-memory bodies. CPython's zlib extensions import deflate/inflate and checksum
APIs, not `gz*` APIs. Python's gzip and HTTP decoding use those memory-oriented
bindings too; using gzip framing is not the same as calling C's gzip-file writer.

Both published alpha.75 native images were exported and all 778 regular ELF
files per architecture inspected with `readelf`. The only `gz*` importers were
`dpkg-deb` and `libapt-pkg`. The [caller table](zlib-2026-gzip-callers.json)
records their hashes and CPython's zlib imports. The service entrypoints, routes,
healthcheck and migrations neither start package-management programs nor load
APT. An amd64 import probe covering the application, Psycopg, SQLite, zlib and
gzip also loaded neither caller. ARM64 received static inspection, not execution.
Import tables are supporting evidence; the source review establishes which
programs the service actually invokes.

The two new `not_affected` statements use
`vulnerable_code_not_in_execute_path` and name only these Debian binaries on
amd64 and arm64 with the inventory's Debian 13.7 identity. They do not exempt
an entire image, wheel-bundled components or other zlib findings. The optional
source-package qualifier is omitted; binary version, architecture and
distribution still have to match one inventory entry. Vexcalibur 1.1.1 formatted
the reviewed local findings offline. It did not decide reachability.

The Dockerfile, base-image digest and dependency lock are unchanged. All 27
earlier statement contents and assessment dates are retained, and raw scanner
reports remain unfiltered. Operator-run package management, custom FFI or
plugins, arbitrary commands and execution after compromise are outside this
assessment. The existing runtime binding still requires review when code,
dependencies or image inputs change.

## Discovery validator retention: November 6, 2026 UTC

Discovery entries now expire after two idle hours rather than one. Their
byte and entry limits, bounded zlib decoding, authenticated HTTP revalidation
and quota accounting are unchanged. The change adds no dependency, database
operation, TLS option, subprocess or native-library entry point. APT remains
outside the service's execution path. The 26 `fixed` statements and the one
APT `not_affected` statement retain their assessments and dates; only the
reviewed runtime binding changes.

## APT package installation: November 5, 2026 UTC

[CVE-2026-109518](https://security-tracker.debian.org/tracker/CVE-2026-109518)
requires an APT package installation over manipulated HTTP, with redirects,
retries and hard-link reuse. Debian marks the installed `apt` and
`libapt-pkg7.0` 3.0.3 as vulnerable; trixie's 3.0.4 contains the fix.

The shipped entrypoint, healthcheck, migrations and application routes run
Python. The Dockerfile installs locked Python dependencies with uv, not APT.
The service neither starts APT nor exposes its acquisition API; GitHub HTTP
requests use HTTPX. The reviewed source contains no subprocess or FFI path to
APT. This supports `not_affected` with
`vulnerable_code_not_in_execute_path`, not component absence or a package fix.

The statement names both packages on amd64 and arm64, using the Debian 13.7
identities from the native reports and signed inventories. The 26 earlier
`fixed` statements retain their contents and assessment dates. Raw scanner
findings remain available, and there is no scanner ignore. The runtime binding
forces another review when application code, dependencies or Docker inputs
change.

APT remains installed and unpatched. This assessment does not cover an
operator installing packages, custom code or plugins, or arbitrary execution
after compromise. Non-root execution is defense in depth, not the basis for
the assessment. No container execution or new native-linkage inspection was
performed for this source-level acquisition-path review.

## Bounded reconciliation tracing: November 5, 2026 UTC

Reconciliation now exports a fixed-size summary and linked logical-request
roots through the existing OpenTelemetry SDK. Local context variables carry
sampling and phase totals; bounded private text uses Python string slicing
and the existing traceback formatter. The change adds no authorization reads,
database query, subprocess, native-library loading or TLS setting. Locked
dependencies and image inputs are unchanged. All 26 `fixed` statements and
their assessment dates remain unchanged; this review adds no exclusion.

## Discovery disconnect retry: November 5, 2026 UTC

The discovery client can repeat one authenticated GET after HTTPX reports a
remote protocol error. It shares the existing transient retry budget,
deadline, parser and quota guard. It adds no write, streaming or token-request
retry, and no new native-library entry point. Dependencies, package identities
and TLS configuration are unchanged. All 26 `fixed` statements and their
assessment dates remain unchanged; this source review adds no exclusion.

## Python 3.14.10 runtime: November 2, 2026

The pinned Python 3.14.10 base replaces 3.14.8. This is Python's
[expedited security release](https://www.python.org/downloads/release/python-31410/)
for the compromised eMudhra intermediate keys. The locked certifi bundle is
also updated to 2026.10.19, and the digest-pinned uv build tool to 0.13.4.
These are package updates, not vulnerability exclusions. The Dockerfile still
doesn't upgrade operating-system packages at build time.

Both base architectures contain Debian 13.7 and `libpcre2-8-0`
`10.46-1~deb13u3`. Debian marks
[CVE-2026-103111 fixed in that version](https://security-tracker.debian.org/tracker/CVE-2026-103111).
The current VEX therefore records `fixed`, replacing the previous
`not_affected` assessment. The three earlier PCRE2 statements now identify
the same installed version. No reachability exclusion remains in the current
statement; raw findings still stay in the unfiltered scan reports.

The Python 3.12–3.14 environments retain Psycopg 3.3.4 and its reviewed source
recipe. The new uv resolver also locks Psycopg 3.3.6 for Python 3.15 and later
because 3.3.4 has no compatible wheels there. That future branch is not used
by the current runtime image and does not extend the tested Python matrix.

The page-cache storage change uses Python's existing zlib binding to encode
validated listing bodies. Admission still checks the raw representation's
size; decoding has a fixed output bound and rejects incomplete or trailing
data. A failed decode discards the entry, and HTTP reuse still requires an
authenticated conditional request. No package or library version changes.
All 26 current VEX statements remain `fixed`; this review adds no reachability
exclusion and makes no claim about the older, unpatched images.

The discovery retry change repeats one authenticated GET after a transient
server response, using the same HTTP client, deadline, quota guard and parser.
It adds no retry for writes or streamed reads and no dependency, native-library
or package change. All current `fixed` statements and their assessment dates
remain unchanged.

## Python 3.14.8 runtime: October 5, 2026

The Python 3.14.8 image included Debian's fixes for the nineteen findings
previously marked `not_affected`. Those statements changed to `fixed`, with the
package versions and Debian 13.7 identities found in that image. The VEX
also retained the earlier OpenSSL fixes and recorded four September OpenSSL
findings fixed by `3.5.7-1~deb13u3`.

PyJWT is updated to 2.15.1 and urllib3 to 2.8.0. These are locked package updates,
not exclusions. The Dockerfile still installs the locked graph without building
dependencies or upgrading Debian packages at build time.

One fixable High finding remained in that base: PCRE2
[`CVE-2026-103111`](https://github.com/PCRE2Project/pcre2/security/advisories/GHSA-r9hj-j2rw-4q3m).
It requires the PCRE2 JIT API. Policy matching uses Python `re`; the service
doesn't call that API or load the named Debian library. The amd64 native
dependency graph was checked again after the update, and an import check
confirmed that its loaded libraries contain no PCRE2. ARM64 is checked
statically using the pinned base and checksum-verified wheels from `uv.lock`.
Its psycopg wheel uses a private PCRE2 library through private SELinux code,
which imports ordinary matching functions rather than JIT APIs.

That `not_affected` statement named only Debian's `libpcre2-8-0`
`10.46-1~deb13u2` on amd64 and arm64. It did not exempt wheel-bundled libraries,
custom FFI, native plugins, or arbitrary programs run inside the container.
Other scanner findings remain visible in the unfiltered release inventories.

## Historical assessment: September 14, 2026

The eighteen CVEs blocking the September 14, 2026 image scans were not reachable through
the shipped service. The final glibc assessment required a native caller review,
described below. All eighteen now have `not_affected` statements; this does not
mean the underlying packages are patched or that every scanner finding was
assessed. A September 19 addition covers one further PCRE2 finding, bringing
the total to nineteen `not_affected` statements for that older runtime.

The release's OpenVEX file contained the individual CVEs, exact
package URLs, explanations, and Debian advisory links. It also retained the two
existing OpenSSL `fixed` statements. This historical review covers fixable High/Critical
findings from the September 14 scans, not every item in the raw inventory.

## Images examined

Both images are from `0.1.0-alpha.41`, source revision
`85ac496f9499d373dc6dfde9afc10832023a991c`.

| Platform | Image digest |
| --- | --- |
| linux/amd64 | `sha256:a205c98e47a94510219e8ff49f336c0f76dca7e93ecf813341cb06ff90d14251` |
| linux/arm64 | `sha256:4cffcd4d30af9afc4bcfa138b508e136a61d60e1ad3530f8ecf1848af2191898` |

Package versions were checked against the corresponding release inventories.
The images' canonical `os-release` files report `VERSION_ID=13` and
`DEBIAN_VERSION_FULL=13.6`. Grype uses the latter in package URLs. The inventory
collector now retains both values; the VEX publisher requires the claimed
identity to be present in the inventory, not merely share a major version.
Historical inventories without a full-version field still validate major-only
claims, but cannot validate a guessed point release.
Each scan reports 20 blocking package/CVE pairs: the two glibc CVEs appear for
both `libc6` and `libc-bin`, giving 18 distinct CVEs.

Grype v0.118.0 was run against both image archives with the same database built
on September 13, 2026. With `distro=debian-13`, none of the new VEX exclusions
matched. The image-derived `debian-13.6` identities let the reviewed findings
match. CVE-2026-5450 initially stayed under investigation until the caller review
was complete. The severity threshold and unfiltered inventory are unchanged.

## Findings

| Debian package version | CVEs | Decision and reason |
| --- | --- | --- |
| `perl-base` `5.40.1-6` | 11, listed individually in VEX | Not affected. Neither the Python entrypoint nor the healthcheck starts Perl, and the service does not embed libperl. The affected Perl regex, archive, socket, serialization, and HTTP implementations are not used. |
| `gzip` `1.13-1` | CVE-2026-41992 | Not affected. No GNU gzip process is started. HTTP gzip decoding uses Python's zlib bindings. The reported bug requires a particular sequence of inputs to GNU gzip. |
| `libpcre2-8-0` `10.46-1~deb13u1` | CVE-2026-86145, CVE-2026-89161 | Not affected. This Debian library is outside the Python/native dependency graph on both architectures. See the private-wheel distinction below. |
| `libsqlite3-0` `3.46.1-7+deb13u1` | CVE-2026-11822, CVE-2026-11824 | Not affected. The affected FTS5 database-page processing requires FTS5 queries. Application schemas, migrations, and queries do not use FTS virtual tables, `MATCH`, or extension loading. There is no database-upload endpoint. This assessment includes the supported SQLite backend. |
| `libc6` and `libc-bin` `2.41-12+deb13u3` | CVE-2026-5928 | Not affected. The application does not use C wide-stream pushback. The native caller check is described below. |
| `libc6` and `libc-bin` `2.41-12+deb13u3` | CVE-2026-5450 | Not affected. The reviewed native callers use fixed numeric/string formats, not the vulnerable allocating character conversion. The general-purpose ncurses format-forwarding API is not exposed by the service. |

### Native-library checks

We examined ELF dependencies and undefined symbols from every native file under
`/usr/local` and `/opt`, then followed their shared-library dependencies. This
deliberately includes unused standard-library and test extensions. Each image
had 138 files in that expanded dependency graph. The only unresolved libraries
were Tcl/Tk dependencies of the unused `_tkinter` module.

On amd64, a read-only, network-disabled import check loaded the application,
PostgreSQL driver, cryptography bindings, SQLite, greenlet, Pydantic, and HTTPX.
`/proc/self/maps` confirmed the loaded library paths. ARM64 was inspected
statically, not executed. Import checks are supporting evidence, not proof of
all request-time behavior; optional native loaders still require code review.

**PCRE2:** Python policy matching uses `re`, but that is not the whole dependency
graph. The ARM64 psycopg wheel bundles its own PCRE2 through its private SELinux
library. That library imports ordinary matching and serialization functions,
not `pcre2_dfa_match` or `pcre2_jit_match`. The amd64 wheel instead bundles PCRE1.
Neither resolves to the Debian PCRE2 library named in these findings. The VEX
products name only the Debian package; they do not exempt wheel-bundled copies.

**Wide-character pushback:** CPython 3.14.7 has no `ungetwc` call. The only
external importer of that symbol in either expanded native graph is
`libstdc++.so.6.0.33`. Its consumers are greenlet and greenlet's test extension;
their C++ imports are allocation, strings, exception support, and runtime
machinery, not wide streams. The amd64 disassembly places the `ungetwc` calls
in `__gnu_cxx::stdio_sync_filebuf<wchar_t>` methods. Python text decoding does
not use that stream implementation. This conclusion does not depend on an
operator retaining a particular locale setting.

**`scanf`:** CPython's source calls use fixed numeric or bounded string formats,
not the allocating character conversion described in
[CVE-2026-5450](https://security-tracker.debian.org/tracker/CVE-2026-5450).
The exact 3.14.7 source archive has SHA-256
`3b48dac8fb59f62eaa67ac83c1eb12bda1b7a08406dd286e252c11a66be27f81`, matching the
image's CPython source record. A string search alone did not justify an
exemption, because native libraries can construct or forward format strings.

We then reviewed calls through the native libraries' `scanf` PLT/GOT entries:
30 call sites on amd64 and 36 on ARM64. The
[caller record](glibc-2026-5450-callers.json) lists binary hashes, instruction
offsets, and format strings. It also covers nine calls within glibc on each
architecture. Three ARM64 format pointers spilled to the stack were followed
manually back to constant data, rather than trusting the linear disassembly
helper's candidate values.

The OpenSSL calls parse URL ports with `%u` or `%d`; the older ARM64 OpenSSL
copy uses a fixed four-part numeric format. CFFI/libffi, libpq, keyutils,
libuuid, and CPython likewise supply fixed formats. SELinux's allocating `%ms`
string conversions are not the affected `%mc` character conversion. None of
those callers supplies the operation that triggers this CVE.

The general format-forwarding path outside glibc is ncurses `vwscanw`. The
service does not use it, and CPython `_curses` does not expose `scanw` or
`vwscanw`. The glibc `fscanf` wrapper forwards the arguments reviewed at its
external callers; no dependency imports `fwscanf`. The service does not expose
an FFI or plugin interface through which repository data could select another
format-taking C function. These are the grounds for `not_affected`, not the
absence of a suspicious string or a promise that arbitrary code in this image
is safe.

## Scope and maintenance

### September 19 addition: PCRE2 pattern conversion

The September 19 scans added CVE-2026-89157 for Debian `libpcre2-8-0`
`10.46-1~deb13u1` on both architectures. The
[PCRE2 maintainer advisory](https://github.com/PCRE2Project/pcre2/security/advisories/GHSA-q8g2-wprr-34m9)
describes an allocation overflow in `pcre2_pattern_convert()` on 32-bit
systems. It requires a large foreign-syntax pattern and PCRE2-managed output
allocation; ordinary pattern matching is not the affected operation.

Our release workflow publishes only `linux/amd64` and `linux/arm64`, both with
64-bit `size_t`. The Debian library is also outside the native dependency graph
reviewed above, and the service does not call this conversion API. The base
image and locked dependencies have not changed since that review. These are
the grounds for `not_affected`; the package itself remains unpatched.

The Vexcalibur-generated statement names only this Debian package version on
amd64 and arm64. It does not exempt private wheel libraries, 32-bit builds, or
arbitrary programs run inside the container. Debian lists `10.46-1~deb13u2` as
fixed in its [security tracker](https://security-tracker.debian.org/tracker/CVE-2026-89157).
The normal base-image update can pick up that fix without adding package
upgrades to the Dockerfile.

### Review boundaries

The verified PostgreSQL default adds a trusted CA bundle and a hostname check
to the existing libpq stream-TLS client. In the [libpq 18.6 TLS client](https://github.com/postgres/postgres/blob/REL_18_6/src/interfaces/libpq/fe-secure-openssl.c),
an explicit PEM bundle loads through OpenSSL's certificate-store file lookup.
[OpenSSL 3.5.9's file lookup](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/x509/by_file.c)
passes a null stack to the PEM reader; this does not add the existing-stack
call that the retained PEM assessment excludes. This change does not alter
package versions, add a new TLS protocol, or exclude any additional finding.

The September 19 target-branch policy change adds authenticated GitHub reference
reads through the existing HTTPX client, validates their JSON responses, and
uses the resolved commit for policy and CODEOWNERS. It does not change the
base image, locked dependencies, native-library loading, or database queries.
The new parsing uses Python's JSON, string, and regular-expression operations;
it introduces no subprocess, FFI, FTS5, or native format-string entrypoint.
The package-specific reachability conclusions above still apply. The VEX
runtime binding records this source review; its vulnerability statements are
unchanged.

The earlier cache partition change kept the existing byte cache and HTTP
revalidation paths. It separates storage budgets and adds fixed-label metrics;
it did not compress, deserialize new formats, or change dependencies. The
same reachability conclusions apply.

The authority discovery change skips duplicate jobs after checking enrollment
through the existing GitHub client. It uses the same Python validation and
database queue methods, with no new native calls or dependencies. The existing
reachability assessments therefore still apply.

The October 4 authority budget change shares branch and policy reads within a
repository attempt and schedules background discovery against the existing
quota reserve. Its database changes use ordinary SQLAlchemy `EXISTS`, `CASE`,
and row updates to preserve direct-event wakeups. It adds no SQLite FTS tables,
`MATCH` queries, extension loading, subprocesses, FFI, or native format-string
calls. Dependencies and image inputs are unchanged, so the package-specific
assessments above still apply.

The authority cursor migration adds one integer column and backfills it through
SQLAlchemy. Discovery checkpoints use ordinary row updates. Sharing the policy
observation during check invalidation changes only which existing Python API
reads are repeated; neither change adds a native input path.

The October 7 authority-page fix replaces a PR-number ordering comparison with
a page-local Python set that detects duplicates. It changes neither HTTP
transport nor native-library loading, database queries, dependencies, or image
inputs. It adds no PCRE2 or other native API entrypoint. The existing package
versions and vulnerability statements therefore remain unchanged; only the
reviewed source binding is refreshed.

These conclusions apply to the shipped service's behavior, including its SQLite
backend. They do not cover arbitrary commands, custom Python code, native
plugins, or externally supplied databases. A change in those behaviors requires
another review even when package versions stay the same. The runtime hash
manifest in the VEX file makes CI stop when application, dependency, or build
inputs change; a maintainer must review the change before recording new hashes.
Package updates also stop the old package URLs from matching. Python bytecode
caches are excluded from both the Docker context and the source binding.

The statement was generated offline with
[Vexcalibur v0.7.0](https://github.com/vexcalibur-dev/vexcalibur/releases/tag/v0.7.0)
from reviewed local findings and versioned package identities, then bound to
the runtime inputs with `tools/release_vex.py bind-runtime`. Vexcalibur formats
the assessment; neither tool establishes reachability. See the
[security policy](../../SECURITY.md#vulnerability-statements) for publication
and attestation details.
