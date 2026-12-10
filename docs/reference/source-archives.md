# Source archives

Starting with alpha.40, releases include
`cpython-source-amd64.tar.gz` and `cpython-source-arm64.tar.gz`. Each bundle
contains the upstream CPython source archive identified by that platform's
image metadata. The release retains the bytes, not just a download link.

Releases containing the Debian source workflow also include `debian-source.tar`,
shared by both platforms. These bundles retain version-matched upstream source
and build recipes. They do not prove the exact inputs used by upstream binary
builders, and the project does not rebuild dependencies to make that claim.

The [alpha.107 source and notice receipt][source-receipt] records how the
published archives covered the reviewed runtime. Older releases contain only
the archives and notices promised by their own inventories.

For machine-readable C-library identities and their source-recipe bindings,
use the companion [wheel-native catalogs](native-components.md). Those catalogs
do not replace the source archives or establish complete source delivery.
To check whether the released image loads your replacement for a bundled
Psycopg library, use the [replacement test](../how-to/test-replacement-library.md).

## CPython contents and identity

Every bundle includes:

- `Python-<version>.tar.xz`, unchanged from the upstream download.
- `manifest.json`, recording the source URL, SHA-256, size, and CPython version.
  It also records the image's platform child digest and the SHA-256 of its
  `distribution-inventory-<architecture>.json` release asset.

The version and expected checksum come from the pinned Docker Official Python
image, not a second version file in this project. Collection checks the
download against that checksum before writing a bundle. The source archive is
never extracted or executed by the collector or verifier.

The signed inventory's `cpython.source_bundle` field names the required asset.
Release verification fails if that asset or its signature is missing. Older
inventories without this field remain verifiable; successful verification of
an old release does not mean it delivered source.

Starting with schema version 2, `manifest.json` lists selected
`bundled_notices` with a path and SHA-256 inside the source archive. Version 2
indexes Expat, libmpdec, and the HACL* SHA-3 notice.

Version 3 also indexes the notices for HACL* MD5, SHA-1, SHA-2, BLAKE2, and
HMAC. The amd64 manifest includes the two BLAKE2 SIMD files selected by that
build; the arm64 manifest doesn't. These entries point to the source files
that contain the notices. They don't inventory every file or built object.

Version 5 also indexes CPython's `Doc/license.rst`. That file contains
the Python project's licenses and acknowledgements for incorporated
software, including Mersenne Twister, mimalloc and the Unicode Character
Database. Read it inside the retained source archive. Its index entry
identifies the upstream notice text; it isn't a list of linked libraries.

The release workflow requires the current index for the reviewed archive.
Older, signed schema versions 1 through 4 remain verifiable with their
original contents.

The collector keeps a reviewed index for each CPython archive, identified by
version and SHA-256:

| CPython | Bundled Expat | Bundled libmpdec |
| --- | --- | --- |
| 3.14.10 | 2.9.0 | 2.5.1 |
| 3.14.11 | 2.11.0 | 2.5.1 |

The indexed notice files have the same SHA-256 values in both archives, and
the same paths below each archive's top directory. A release stops at
collection when the base image names an archive without a reviewed index. The
index for an earlier archive stays in the collector, because the release
rescan verifies published bundles with the current code.

### pip in an earlier image layer

Schema versions 4 and 5 also include `image-manifest.json` and
`layer-sources/pip-<version>.tar.gz`, where the version is the pip release
bundled with that CPython archive. An earlier layer ships pip before a later
layer removes it from the final filesystem. Both layers still ship with the
image, so the source bundle includes pip even though the final filesystem
inventory doesn't list it.

The verifier hashes the raw OCI manifest and compares it to the released
platform digest. It then requires the reviewed pip layer for that platform.
The bundle's `layer_sources` entry records the wheel path and hash checked
inside that layer, plus the pip source archive's path and hash. The retained
archive contains pip's license texts and its vendored sources.

| CPython | pip in the earlier layer |
| --- | --- |
| 3.14.10 | 26.2.2 |
| 3.14.11 | 26.3 |

The reviewed layer digests belong to one base image digest. A rebuilt base
with the same CPython archive needs its own reviewed layers.

This evidence covers pip, not every file from an earlier layer. The Python
3.14.11 base image is an example: its first layer holds glibc
`2.41-12+deb13u5`, OpenSSL `3.5.9-1~deb13u1` and libzstd `1.5.7+dfsg-1`,
which later layers replace. The [Debian source bundle](#debian-contents-and-identity)
covers the installed versions, not those superseded ones.

## Verify a CPython source bundle

Use Bash with Python 3.12 or newer, GitHub CLI, and Cosign installed. Start from
a trusted checkout of the release tag. The commands below read files and
contact GitHub and Sigstore; they do not start the application. GitHub CLI
must be authenticated for attestation verification.

Download these assets from the same GitHub release into the checkout root:

- `digest-amd64.txt`
- `distribution-inventory-amd64.json` and its `.sigstore.json` file
- `cpython-source-amd64.tar.gz` and its `.sigstore.json` file

For arm64, replace `amd64` in the filenames and commands. The digest file
identifies the platform child, not the multi-platform index. Confirm it
matches the platform you intend to use before continuing.

```bash
set -euo pipefail
for artifact in distribution-inventory-amd64.json cpython-source-amd64.tar.gz; do
  gh attestation verify "$artifact" \
    --repo stampbot/extra-codeowners \
    --signer-workflow stampbot/extra-codeowners/.github/workflows/release.yml \
    --source-digest "$(git rev-parse HEAD)" \
    --source-ref refs/heads/main
  cosign verify-blob "$artifact" \
    --bundle "$artifact.sigstore.json" \
    --certificate-identity https://github.com/stampbot/extra-codeowners/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-sha "$(git rev-parse HEAD)"
done

python -I -S -B tools/release_sources.py verify \
  --architecture amd64 \
  --platform-digest "$(<digest-amd64.txt)" \
  --inventory distribution-inventory-amd64.json \
  --bundle cpython-source-amd64.tar.gz
```

GitHub CLI and Cosign report successful verification. The Python command
succeeds silently with exit status zero. Stop if any command fails; a valid
archive checksum alone does not authenticate its publisher.

The verifier rejects altered source bytes, a changed inventory, missing or
duplicate members, links, and unexpected archive entries. Downloads and
verification limit the CPython archive to 64 MiB. Schemas 4 and 5 add up to
4 MiB for pip source and 64 KiB for the OCI manifest. The outer bundle is
limited to 69 MiB plus 64 KiB before and after decompression; older bundles
keep their 65 MiB limit. These limits don't bound what the upstream archives
expand to if you extract them yourself.

For license texts already present in the runtime, use the separate
[recipient notice bundle](recipient-notices.md).

## Debian contents and identity

`debian-source.tar` contains the source packages named by the installed Debian
package metadata on both platforms. A source package used by both images appears
once. The collector uses an explicit source version when the binary package
records one, so an epoch or a binary-only rebuild suffix does not silently select
a different source release.

The archive contains `manifest.json` and a directory for each package under
`sources/<package>/<URL-encoded-source-version>/`. Each directory holds the
Debian `.dsc` descriptor and every source file listed in its `Checksums-Sha256`
field. That includes the Debian patches and build recipes, whether they are in
a separate Debian archive or part of a native source package. Files inside these
source archives are not extracted or executed during collection or verification.

The manifest records each file's name, size, SHA-256, and Debian Snapshot
locator. Its `images` object binds both platform digests and the hashes of both
distribution inventories. Each inventory's `debian.source_bundle` field names
the required release asset. A missing bundle or signature fails release
verification when either signed inventory requires it.

Collection obtains descriptors over HTTPS from [Debian Snapshot][snapshot].
Source archive bytes must match the descriptor's SHA-256 and size. Snapshot's
SHA-1 addresses locate files; they are not a substitute for authenticating the
release. The original descriptor signatures remain in the bundle, but this
collector does not verify them against Debian developer keyrings.

This bundle covers installed Debian packages, not libraries supplied by a Python
wheel merely because they have the same name. For example, Debian's OpenSSL
source does not stand in for Psycopg's bundled OpenSSL source.

### Reusing retained Debian sources

An application-only release does not need a new Snapshot lookup for source
bytes the project already retains. Before collection, CI checks the five most
recent GitHub releases for a completed immutable release containing both
distribution inventories and the Debian bundle. It resolves that release's
tag to its commit and verifies the inventories' official release-workflow
attestations, pinned to that commit and `refs/heads/main`, with self-hosted
signers rejected.

If both platforms' complete source-package identity set matches the new
inventories, CI downloads and authenticates the old bundle too. The existing
verifier checks its old image binding, every descriptor, archive hash, size
and structural limit. CI then copies the same source bytes into a new bundle,
changes only the manifest's image/inventory binding, and verifies it against
the new inventories. The new release signs and attests that new bundle.
No old application or collector code is run, and no source archive is extracted
or built. The Snapshot provenance describes where the bytes were originally
collected, not a fresh network read during every release.

No candidate or a changed source identity takes the ordinary Snapshot path.
A failed attestation, malformed bundle, bad checksum or GitHub verification
error stops the release; it does not authorize fallback past a failed trust
check. Routine matching releases can therefore finish during a Snapshot outage,
but a new source version still needs successful collection. No source lock
file or manually selected previous version is required.

The collector's `reuse-release` command returns `0` after verified reuse, `3`
only when fresh collection is required, and `1` for an evidence or I/O failure.
Its GitHub CLI calls have 90-second metadata/verification deadlines and
600-second download deadlines. The CI job retains its 20-minute overall limit.
See the [source-reuse decision](../explanation/adrs/2026-11-05-reuse-authenticated-debian-sources.md).

## Verify the Debian bundle

Use the same Bash, Python, GitHub CLI, and Cosign prerequisites as above, from a
trusted checkout of the release tag. Download `debian-source.tar` and its
`.sigstore.json` file, both distribution inventories and their signatures, and
both `digest-<architecture>.txt` files from that release into the checkout root.

Run the attestation and signature verification loop above with these three
artifact names: `distribution-inventory-amd64.json`,
`distribution-inventory-arm64.json`, and `debian-source.tar`. Then check the
contents against both inventories:

```bash
python -I -S -B tools/release_debian_sources.py verify \
  --inventory-amd64 distribution-inventory-amd64.json \
  --inventory-arm64 distribution-inventory-arm64.json \
  --digest-amd64 "$(<digest-amd64.txt)" \
  --digest-arm64 "$(<digest-arm64.txt)" \
  --bundle debian-source.tar
```

Success is silent with exit status zero. The verifier requires every source
package identified by either inventory and every archive named by its descriptor.
It rejects wrong versions, altered bytes, links, duplicate paths, and extra or
missing files. Verification does not extract anything.

The bundle is limited to 512 MiB, each source file to 256 MiB, and each metadata
document to 2 MiB. The current collector supports Debian 13 and at most 256
source packages, with fewer than 32 source archives per descriptor. Other base
distributions need an explicit collector update; a failed lookup never counts
as a complete source bundle.

[snapshot]: https://snapshot.debian.org/

## Python source distributions

Releases containing the Python source collector include
`python-source-amd64.tar.gz` and `python-source-arm64.tar.gz`. Each holds the
upstream sdists listed in `uv.lock` for the distributions installed on that
platform. Package names and versions must match; downloads must match the
lock's SHA-256 and size. The collector never extracts or runs them.

Release jobs can reuse cached downloads. The collector checks the size and
SHA-256 of every cached archive against the current source plan before it
uses the bytes. Missing or mismatched bytes trigger a fresh download from
the reviewed origin. If those bytes can't be verified, the build stops.
The collector also rejects symlinks in place of cache files. The cache
doesn't change which sources a release must include.

`manifest.json` binds the bundle to the platform digest, inventory hash, and
lock hash. It lists each archive under `sources/<package>/`. The application's
own sdist is delivered separately in the same release. Packages without a
locked sdist appear in `unresolved_sources` unless a reviewed, exact-version
source recipe is available. An unresolved entry is a missing source-delivery
item, not an exemption. These archives do not supply every native library
embedded in a wheel.

For `psycopg-binary`, the bundle retains the wrapper source and build recipes
from the commit named by the upstream signed release tag. The manifest gives
the tag object, commit, archive hash and size, and paths to the recipes.
The collector verifies the downloaded bytes and doesn't run the recipes.

The wrapper archive doesn't supply the native libraries that Psycopg bundles.
Their source is recorded separately. A wheel update needs a recipe for that
version; it doesn't inherit the previous wheel's source evidence.

The signed inventory selects wrapper-recipe delivery with
`python.source_recipe_schema: 1`. Schema 2 also retains the reviewed source
RPMs described below. Inventories without the field retain the original
locked-sdist-only contract. Historical rescans verify the sources promised by
that release, without requiring archives added by a later collector.

The inventory's `python.source_bundle` field requires the bundle and its
signature during release verification. Older inventories without the field do
not imply source delivery. From a trusted checkout of the release tag, download
the bundle, its signature, the matching inventory and signature, and the platform
digest file. Verify the signatures and attestations using the loop above with
`distribution-inventory-amd64.json` and `python-source-amd64.tar.gz`, then run:

```bash
python -I -S -B tools/release_python_sources.py verify \
  --architecture amd64 \
  --platform-digest "$(<digest-amd64.txt)" \
  --inventory distribution-inventory-amd64.json \
  --lock uv.lock \
  --bundle python-source-amd64.tar.gz
```

Use the lock from that release tag, not today's main branch. Verification
succeeds silently with exit status zero. It rejects changed identities, hashes,
sizes, duplicate or unexpected archive members, and filesystem links. Each
sdist is limited to 64 MiB; the bundle is limited to 256 MiB before and after
decompression. No dependency is rebuilt to produce this evidence.

### Psycopg's distro-library sources

Schema 2 Python source bundles also contain source RPMs for the packages
reported by the audited Psycopg wheel SBOMs. For 3.3.9 that is three source
packages on amd64 and four on arm64; 3.3.4 reported six and eight, respectively.
Each source RPM contains its upstream sources, distro
patches, and RPM build recipe. Files appear under
`native/psycopg-binary/<architecture>/`; `manifest.json` lists them in
`native_sources` with their source package, reported binary package, SHA-256,
and size. The same verification command above checks these files too.
To locate selected notices inside those RPMs, use the
[version 2 native catalog](native-components.md#selected-upstream-notices).

The recipe is checked in under `tools/source_recipes/`. Its package identities
were matched against CentOS and AlmaLinux repository metadata; the source
downloads were checked against those checksums and the vendors' package
signatures before the pins were recorded. Release collection uses those exact
URLs and hashes, not a fresh repository lookup or package upgrade. It does not
install the RPMs or run their recipes.

The installed wheel's SBOM must match the reviewed hash for that architecture.
A changed, missing, duplicate, or linked SBOM stops collection and requires a
recipe review. This prevents a changed wheel from silently inheriting the
previous native-source claim.

These source RPMs cover the distro packages reported by those SBOMs, not
Psycopg's custom-built libraries or components the SBOM does not list.
Schema 4 adds the custom-library sources below. Keeping a version-matched
source recipe is not a claim that rebuilding it produces byte-identical wheels.

### Cryptography's embedded OpenSSL source

Starting with schema 3, the release includes the OpenSSL source archive named
by Cryptography's wheel SBOM for each platform. It appears in the Python source bundle
under `embedded/cryptography/<architecture>/`. The manifest's
`embedded_sources` records the component version, archive URL, SHA-256, size
and reviewed wheel-SBOM hash, alongside the same platform/inventory binding
used for the other sources. The verification command above checks these bytes
too; no new asset or command is needed.

The reviewed recipe selects `sboms/sbom.json`, not Cryptography's separate
Rust SBOM. Its two platform hashes bind the claim to the inspected wheel
metadata. The recipe for each Cryptography version pins the OpenSSL version
and archive hash. Maintainers check the archive against OpenSSL's published
checksum before adding a recipe.
The source archive retains OpenSSL's license text. This does not make the
recipient notice inventory complete or establish an upstream binary's exact
build inputs.

Collection accepts the reviewed OpenSSL GitHub release URL and at most one
HTTPS redirect to GitHub's release-asset host. It forwards no request headers
or body to that host. Other source providers still cannot redirect. Downloaded
bytes must match the reviewed size and checksum; a redirect or download
failure cannot waive either check. The collector never extracts or executes
the source archive, and it does not rebuild or upgrade a dependency.

A changed or missing selected SBOM, or a Cryptography version without a
reviewed recipe, stops schema 3 collection. Review its source mapping and
update the recipe before publishing. Historical schema 0–2 inventories keep
their original contract; verifying an older release does not retroactively
require this archive. The [alpha.107 receipt][source-receipt] covers the
version-matched sources published for its wheel and both image digests.

### Psycopg's custom-library sources

Schema 4 retains the sources for libraries Psycopg builds separately from
its distro RPMs. The files live under
`embedded/psycopg-binary/<architecture>/`. Each `embedded_sources` entry
gives the archive URL, version, SHA-256 and size.

| Source | Psycopg 3.3.4 | Psycopg 3.3.9 |
| --- | --- | --- |
| PostgreSQL (libpq) | 18.0 | 18.6 |
| OpenSSL | 3.5.4 | 3.5.9 |
| OpenLDAP | 2.6.9 | 2.6.16 |
| MIT Kerberos | Uses distro Kerberos | 1.22.2 |

Psycopg's wrapper archive contains the build recipes and inline libpq patches.
In 3.3.9, MIT Kerberos supplies the five custom Kerberos libraries, including
`libcom_err.so.3.0`. Cyrus SASL still uses `libcom_err.so.2.1` from a distro
RPM. There are separate source entries for those two copies.

Each platform's recipe binds its wheel SBOM and custom libraries by path,
SHA-256 and size. A changed, missing, duplicated or linked
library stops collection, even if the SBOM did not report that change. A new
Psycopg version needs a new reviewed recipe. Historical schema 0–3 inventories
keep the source contracts they originally declared.

For 3.3.9 the retained OpenSSL and PostgreSQL archives match the tag archives
named by the upstream build recipe. For 3.3.4 the bundle instead supplies
the official release tarballs. Both versions pin source size and SHA-256;
the collected files are version-matched evidence, not proof that the source
and recipes reproduce the wheels. The collector doesn't build or execute
the sources.

### The amd64 Psycopg libxcrypt build

Schema 5 also retains the libxcrypt 4.5.2 tarball and the manylinux install
script for amd64 Psycopg. The entry in `embedded_sources`
records the wheel hash, the installed `libcrypt` file's hash and size, and the
builder image digest. Its `build_recipe` field records the script's path and
hash. For 3.3.9, `build_recipe_dependencies` also identifies the
`build_utils.sh` helper from that builder. The collector stores the scripts
as data and doesn't run them.

The script from the pinned manylinux commit matches the copy in the builder
image. The wheel's `libcrypt` file has the same code as the builder's library,
even though the full file hashes differ. This
records that source and recipe; it does not prove a reproducible build or
supply everything needed to relink the wheel. The arm64 library still uses
the separate RPM source. Schema 4 and earlier bundles are unchanged.

### The CFFI and Protobuf wheels

Schema 6 adds `wheel_supplements` to the Python source manifest for amd64
and arm64. Each entry identifies the locked wheel, the installed extension,
and the retained Python source archive by SHA-256. If any of those change,
the collector requires a new recipe instead of reusing the old evidence.

- CFFI 2.1.0 statically links libffi 3.4.6 into `_cffi_backend`. The bundle
  contains that version's source tarball (including its `LICENSE`) and the
  CFFI workflow that builds it. Debian's separately installed `libffi8`
  does not cover this copy.
- Protobuf 7.35.1 includes `utf8_range` in `google/_upb/_message.abi3.so`.
  The locked Protobuf source archive already contains the C sources. The
  supplement adds their separate `utf8_range.LICENSE` notice from upstream.

Look under `supplements/` in `python-source-<arch>.tar.gz` for these files.
`manifest.json` records each path, origin, SHA-256 and size. The collector
verifies the files without running the CFFI workflow. These entries retain
version-matched source and notices; they do not reproduce either wheel build.

### The charset-normalizer wheel

Schema 7 also records the mypyc runtime inside the charset-normalizer
3.4.9 wheels. Its entry in `wheel_supplements` identifies the wheel and
the compiled extension by SHA-256. The wheel's own license doesn't
include the runtime's notices.

The bundle supplies `mypyc.LICENSE` and the three possible upstream source
archives. Both shipped binaries export `CPyImport_SetDunderAttrs`. Of the
published versions the upstream build could select, only 1.20.2, 2.0.0, and
2.1.0 contain that function. The license file is identical in all three,
including the Python Software Foundation terms for portions of the
runtime. The manifest lists `source_candidates` rather than choosing one
compiler version: the published wheels and SBOMs don't record that choice.

## Rust dependencies in Python wheels

Releases whose inventory declares `python.rust_source_bundle` also supply
`rust-source-amd64.tar.gz` and `rust-source-arm64.tar.gz`. These contain the
crates.io archives identified by the wheels' embedded CycloneDX SBOMs. Each
archive includes the source and notices supplied by its upstream package.

The collector reads each wheel's version-matched Python source distribution
and its top-level `Cargo.lock`. A registry dependency must match a lockfile
entry with a crates.io origin and SHA-256 checksum. Workspace entries point
back to the retained Python source archive. Crate downloads use fixed
crates.io URLs, not the SBOM's download hints. The collector checks hashes,
rejects redirects, and never executes upstream code or extracts it to disk.

`manifest.json` maps the reported Cargo components to those sources. It records
the SBOM and lockfile hashes, preserves declared licenses, and binds the result
to the platform inventory, Python source bundle, and notice manifest. Missing
or ambiguous mappings stop publication. This covers the Cargo components
reported by those SBOMs. See the [wheel-native catalogs](native-components.md)
for the separately reviewed C libraries. Neither inventory decides license
compliance.

Schema 2 adds `registry_crate_notices`. Each entry names the crate archive,
hashes its `Cargo.toml`, and records the crate's own license declaration
separately from the wheel's SBOM. The entry lists the paths, sizes, and
SHA-256 hashes of selected notice files inside the crate. It includes the
file named by `package.license-file` when present, even if its filename
doesn't look like a license.

Some crates omit texts that upstream publishes separately. For the reviewed
`wit-bindgen-rt` archive, the bundle includes three such files under
`notices/wit-bindgen-rt/0.39.0/`. `upstream_notices` records the pinned source
URL, size, and SHA-256 of each. Workspace components still point to the
retained Python source archive. The index does not say which features were
compiled into a wheel or whether every copyright holder's notice is present.

From a trusted checkout of the release tag, download the platform's Rust and
Python source bundles, recipient notice bundle, inventory, and digest file.
Verify the signatures and attestations for all four bundles/inventory files
using the earlier verification loop, then run:

```bash
python -I -S -B tools/release_rust_sources.py verify \
  --architecture amd64 \
  --platform-digest "$(<digest-amd64.txt)" \
  --inventory distribution-inventory-amd64.json \
  --lock uv.lock \
  --python-sources python-source-amd64.tar.gz \
  --notices recipient-notices-amd64.tar.gz \
  --bundle rust-source-amd64.tar.gz
```

Verification succeeds silently. It rereads the retained SBOMs and lockfiles
and checks every crate archive against the resulting plan. For schema 2 it
also reconstructs the notice index and checks the supplemental texts. The
release workflow requires that schema with `--require-notice-index`; leave
the flag off for historical schema 1 bundles. A crate archive is
limited to 16 MiB; the complete bundle is limited to 128 MiB before and after
decompression. Older inventories without `python.rust_source_bundle` do not
promise this evidence, so historical rescans do not require it retroactively.

[source-receipt]: ../maintainers/evidence/2026-11-23-alpha107-source-and-notices.md
