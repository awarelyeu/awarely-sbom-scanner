# API modes

Local `app` and `host` collection need no account and never contact the API. Awarely Monitor Pro enables separately scoped machine credentials in Settings → Assets. Organization managers must satisfy the sensitive-action MFA gate to create, view or revoke them. Save the generated configuration once; the secret cannot be retrieved later. Rotation can reuse an existing source. A new source is a new independently maintained inventory snapshot, not merely a new token.

## Local CycloneDX validation

In builds that include the `validate` command, run `awarely-scan validate --input inventory.cdx.json` before importing a file. This command works offline, reads one regular file and creates no output file. Exit status 0 means the inventory profile passed, 2 means invalid input or arguments, and 5 means interruption or timeout.

The inventory profile accepts CycloneDX JSON 1.4–1.7 with a components array. It checks document identifiers and versions, timestamps, component types and names, supported package identities, property types, hash algorithms and digest lengths. It rejects duplicate JSON members, duplicate component or service references and unresolved local dependency references. It does not evaluate every optional extension in the official schemas, recompute artifact hashes, establish provenance or guarantee coverage.

For compatibility, `import` still accepts a missing component type with a notice. The explicit `validate` command rejects that omission. Use `import` to normalize external inventories before `check` or `sync`. The latter two commands accept the flat 1.6 inventory format with package evidence. Nested package inventories must be normalized first. A failed validation prevents publication of the local inventory or submission of a snapshot.

## Document metadata

Each local export is a new CycloneDX 1.6 document with a UUID, revision 1, UTC timestamp, collector version and generation context. Even re-importing the same file creates a new document. The original author and identifier do not describe the normalized output. A development build reports `dev`. Managed scans also record the pinned Syft version.

Use `--author "Release team"` with `app`, `host`, `import`, `guided` or `syft` to declare a name (1–120 bytes). It is visible to anyone receiving the file. Otherwise the file records `awarely:author-status=not-declared`. The scanner never derives a name from Git or the operating system. The check and sync requests omit the document UUID and author.

For reproducible binary packages, `scripts/package_release.py` accepts the same optional author. It uses a stable UUID derived from the document and labels the UTC source commit time with `awarely:timestamp-basis=source-commit-time`. That timestamp does not measure when packaging ran.

## SBOM types

The CycloneDX metadata properties `awarely:sbom-type` and `awarely:sbom-type-origin` describe the document locally. Origin `collection` means Awarely generated the inventory. Origin `import` means an unverified declaration survived normalization. These fields do not change check or sync requests, coverage, or exit codes.

| Type | Meaning and current support |
|---|---|
| `source` | Native app collection from manifests or lockfiles, including a production dependency selection. |
| `build` | The release packager generates an incomplete SBOM during the binary build. |
| `analysed` | An explicit declaration of post-build artifact analysis in an imported SBOM. |
| `deployed` | The selected host or offline root's installed DEB or RPM packages. Release contents and actual use remain unverified. |
| `runtime` | An imported declaration of observed execution. This CLI does not instrument processes. |
| `unknown` | Insufficient or conflicting information, including mixed directory scans via Syft. |

Use the lowercase type property on imported CycloneDX documents or a single named lifecycle matching a type. The phases `pre-build` and `build` map to Source and Build respectively. The installed package inventory lifecycle maps to Deployed. A `post-build` phase alone cannot establish artifact analysis, and `operations` alone cannot distinguish deployment from runtime observation. Multiple phases or duplicate declarations remain unknown. No type verifies authenticity or binds a file to a release.

## Check

`awarely-scan check --input app.cdx.json --credentials credentials.json --output check.json`

Posts a normalized, minimized snapshot. For application dependencies, the service checks the preceding 12 months by advisory publication date across its available feeds. Supported Linux packages use all available official distribution advisories, without that publication-date cutoff. Results include matching component details and descriptions. The check never saves submitted inventory or sends email. Multiple feed records for one identifier are merged before evaluating version ranges.

The v1 JSON field `matches[].cveId` can contain a CVE, GHSA or EUVD identifier. The service groups an EUVD or GHSA record under a CVE when the feed provides that explicit alias. Otherwise the advisory keeps its own ID. The existing `summary.matchedCves` field counts distinct matched advisories. Use these JSON fields for automation. CLI v0.14.0 rejects reports containing standalone EUVD IDs. The updated client accepts them and preserves the original report.

The JSON contains `components`, `matches`, `summary` and `coverage`. Each match refers to submitted components by `componentIndex`, and includes precision and advisory products/ranges. `version` means the declared exact version falls inside a comparable advisory range, not proof of exploitation or deployment. `product` requires review. Missing versions, unassessed distribution packages, imported ecosystems without enabled CVE assessment, and unsupported version syntax appear in `coverage.unevaluated`. Imported Maven, npm, PyPI, NuGet and Go identities can be assessed. NuGet/Go require ecosystem-typed advisories and exact package identity; unsupported ranges remain product-level with ADVISORY_RANGE_NOT_EVALUATED. Go toolchain/stdlib and invalid module identities return PACKAGE_IDENTITY_NOT_EVALUATED. Composer, RubyGems and Cargo are inventory/sync only. Distribution checks also return `coverage.distributionEvaluated`, `coverage.distributionCatalogs` and per-match `distributionEvidence`, including the source-package version and fixed distribution version. RPM evidence additionally identifies the binary package, installed EVR, architecture, module stream and official advisory. RPM comparison uses that binary EVR; the source RPM version is retained separately. Ubuntu entries without a published fix can include untriaged cases and remain `product` matches requiring review. No saved inventory or email is changed by `check`. Unsupported ecosystems must not be interpreted as unaffected. Partial inputs can be checked but remain partial in coverage.

## Sync

`awarely-scan sync --input app.cdx.json --credentials credentials.json --output receipt.json`

The credential fixes application/source/tenant on the server. Sync replaces only that source. Common package identities and versions count once across applications; replacing a source does not remove another source's or a manual import's membership. The saved source is used by Monitor reports and configured alerts. To see it in an already-open browser, reload the inventory. No additional Save click is needed for an API commit.

The CLI reads the current source revision and commits with `If-Match`. Another writer wins safely: a stale revision returns HTTP 409 and the CLI exits 6. Inspect/recollect before retrying. For explicit automation, use `--expected-revision REV --idempotency-key KEY` (16–80 letters/digits/underscore/hyphen). Transport/503 retries reuse the same request/revision/key, with bounded backoff. Replay records are retained for at least 24 hours while present; reuse with a different payload fails. A new CLI invocation creates a new key unless one is provided.

In v0.14.0, a source sync can retry a short `SYNC_BUSY` response or a standard gateway burst rejection up to ten times, with randomized delays. Other transient errors have at most two retries. The CLI respects the existing deadline and server delay, preserves the original body, revision and idempotency key and never retries a revision conflict.

An uncertain transport failure may occur after a commit. If exact retry reconciliation is needed, retain an explicit revision/key outside the CLI. The next ordinary sync reads the latest revision and replaces the same source; it does not append duplicates. If saving the local receipt fails after the API committed, exit 4 does not roll back the server. Fix the output location and inspect the inventory.

Partial snapshots cannot sync, including package.json fallbacks, requirements files or unresolved workspace entries. Use local upload/check to review these inputs. Empty source replacement requires `--allow-empty`; otherwise deletion is refused. Revoking a token does not delete its inventory. Clearing a source requires a new complete empty snapshot and explicit confirmation. Organization deletion disables machine access and deletes its managed inventory.

## Large inventory pilot

The server must enable the organization before a large source can be submitted. Local collection and selected CycloneDX imports support up to 50,000 entries and 40 MiB. A normalized snapshot above 5,000 entries or 2 MiB uses one checksummed, gzip-compressed JSON request. The 2 MiB wire limit remains in effect. The expanded source and the normalized organization inventory each have a 24 MiB limit. A pilot organization may store up to 50,000 unique components and 100,000 occurrences across all Scanner sources, subject to storage limits.

For a check the client negotiates `gzip-json-v1`. The client verifies the complete response, including the expanded byte count, SHA-256, component identities and evidence indices. The pilot allows up to 12,000 advisories, 60,000 component matches, 32 MiB expanded and 5 MiB on the wire. The first limit reached applies. If a check returns `RESULT_LIMIT`, use an authorized source sync and the asynchronous 12-month report in Monitor. Inspect gaps before deciding that a version is unaffected.

## Default service limits and errors

| Boundary | Limit |
| --- | --- |
| Normalized request | 2 MiB; 5,000 components |
| Inventory per organization | 5,000 unique identities; 50 applications; 2 MiB combined normalized data |
| Scanner sources | 50 per organization; 2 MiB source snapshot storage |
| Credentials | 100 active; 200 directory entries until expiry cleanup; 1–90 days |
| Check response | 5 MiB; 2,000 advisory identifiers; 10,000 component matches |
| Check budget | 6 per minute per organization and credential |
| Sync API budget | 30 requests per minute per organization and credential (GET counts) |
| In-flight requests | 2 per organization per operation |
| Catalog freshness | At most 48 hours |

Global gateway/concurrency limits may also return 429 during load. The development client respects a numeric `Retry-After` of 1–60 seconds within the remaining deadline. Only explicit `SYNC_BUSY` and gateway burst responses on sync can receive up to ten retries with increasing jitter. Other transient errors retain at most two retries. Retries reuse the original revision, body and idempotency key. A 409 requires reviewing the source revision. Size/resource limits return an error instead of a truncated success. A stale, corrupt or unavailable catalog returns failure, not an all-clear. 401 indicates invalid/expired/revoked credentials; 403 indicates insufficient scope or changed access; 422 rejects incomplete or unconfirmed empty snapshots.

There is no `--insecure`, redirect following, automatic credential discovery, project execution or background upload during local collection. The optional Linux automation service explicitly runs source-scoped synchronization. Credentials and outputs must be protected as sensitive files. The default origin is supplied in your downloaded configuration, not discovered from repository contents.

## Automated managed collection

From v0.10.0, `awarely-scan syft --ecosystem npm|python|java|other --path DIR --output FILE` exposes the same pinned producer used by guided mode. It remains separate from API operations: only `check` or `sync` transmits normalized inventory. `--allow-download` explicitly permits preparation of the fixed, digest-verified tool; without it an existing verified cache is required. It does not install application dependencies or execute project commands. The total preparation/scan deadline is bounded by `--timeout` (1–300 seconds). Partial inventories retain exit code 3 and cannot synchronize.

The [Jenkins integration](https://github.com/jenkinsci/awarely-scan-plugin) invokes these existing contracts and documents its agent, credential and publication boundaries separately.

## Offline review

`assess --input inventory.cdx.json --report report.json` validates the complete v1 check response against the ordered normalized components, versions, distribution evidence and coverage. JSON output uses zero-based component indexes. Each advisory has a separate finding. A version match yields `affected`, product precision or no match stays `unknown`, and an explicit coverage gap produces `unevaluated`. Positive evidence persists alongside gaps. Only a separate, scoped assessment can establish non-applicability. The report is local input. Authenticity and current freshness need independent checks. No change to the Jenkins report, sync requests or the check endpoint.

`inspect` counts missing versions, PURLs and unknown licenses on flat CycloneDX lists. CI can require an exact license label with `--allow-licenses`. Review multi-license choices, expressions and missing fields separately. A label match alone does not determine legal rights.

`convert` supports flat CycloneDX inventory JSON with one named root and local dependsOn edges, and a single-document SPDX 3.0.1 JSON-LD profile with a shared CreationInfo, one software_Sbom, one root software_Package, contained packages and local dependsOn relationships. Use the fixed SPDX context. The scanner does not load remote contexts. Output targets are spdx-3.0.1, cyclonedx-1.6 and cyclonedx-1.7. Preserve the source. Conversion requires `--allow-loss` and a new destination. A normalized graph loses original document identity, lifecycle, signatures, properties, hashes other than SHA-256/384/512 component digests, licenses, external evidence, classification, dependency completeness and empty relationship lists. Check generated documents against the target schema. For API operations, run `import` on CycloneDX first. Never substitute a conversion for signed release evidence.

### Evidence and age policies

Use `import --details` for CycloneDX with explicit component references and local edges. The normalizer remaps the references of supported package ecosystems. It omits ambiguous merged installations, unresolved endpoints and private URLs. It retains SHA-256/384/512 package hashes and single labels on top-level components. For uniquely referenced top-level components it can also retain organization names without contacts, simple CPE 2.3 application identifiers with an exact matching version, and exact public npm tarball URLs with unambiguous SHA-2 digests. Private URLs, extension fields, wildcard CPE versions and ambiguous copies are omitted. Supported AND/OR expressions remain expressions. No vendor or CPE is derived from package names. Keep the original for other evidence. Default imports still emit identities only.

Use `inspect --require version,purl,relationship --max-age-days 90` on the **original** flat document before conversion. A converted or normalized document has a new creation time. Also available are `manufacturer`, `supplier`, `license`, `uri` (HTTPS), `cpe`, `hash` (component SHA-256/384/512) and `distributionHash` (SHA-2 on an HTTPS distribution reference). These are presence checks. A relationship must lead from the document root. Unreachable components remain unlinked. Set the age limit to 1–3650 days. Missing dates and dates more than five minutes ahead fail the age policy. Exit 0 means the policy passed, 1 means failed, 2 means invalid input. Use a CI schedule when periodic checks are required.

### Signed OpenVEX

Obtain the expected author and lowercase SHA-256 fingerprint of the DER SubjectPublicKeyInfo from a trusted source independent of the statement. Use an Ed25519 public key in SPKI PEM and a detached 64-byte signature of the exact JSON bytes. Never use a private key with this command.

```sh
awarely-scan vex --input detailed.cdx.json --vex statement.json --signature statement.sig \
  --public-key publisher.pem --fingerprint "$TRUSTED_SPKI_SHA256" --author "$EXPECTED_AUTHOR" --max-age-days 90
```

The OpenVEX 0.2.0 subset requires a recognized advisory ID and exact versioned product PURL. Subcomponent statements and unmatched products count as unmatched. Duplicate decisions are rejected. Both the statement and document must be within the age limit (default 90 days). The output is separate from scanner findings. A signed `not_affected` statement applies only to its advisory and product and requires an impact statement or supported justification. The verifier cannot establish publisher authority, revocation status, the latest revision or correctness of the assertion. Exit 0 means at least one match, 1 means no exact matches and 2 means invalid or untrusted input. Inspect the unmatched count even on success.

## Organization policy

Use a local file obtained from your organization independently of the signed document. Distribute it via a trusted configuration channel. A file supplied alongside an untrusted document cannot establish issuer authority. Replace the illustrative key fingerprint and expiry dates before use.

```json
{"version":1,"expiresAt":"2027-12-31T00:00:00Z","issuers":[
  {"author":"Example publisher","spkiSha256":"0000000000000000000000000000000000000000000000000000000000000000","expiresAt":"2027-06-30T00:00:00Z","revoked":false}
]}
```

```sh
awarely-scan vex --input inventory.cdx.json --vex statement.json --signature statement.sig --public-key publisher.pem --trust-file issuers.json --report check.json
awarely-scan inspect --input inventory.cdx.json --allow-licenses MIT,ISC,Apache-2.0 --license-expressions
```

The same JSON works in Monitor. Use UTF-8, at most 64 KiB, 1–256 issuers, exact UTC timestamps with whole seconds, exact author names up to 200 UTF-8 bytes and lowercase SHA-256 of the DER SubjectPublicKeyInfo. Each key occurs once. Rotate by adding the replacement key with a distinct fingerprint. Set `revoked` to true to reject all statements for a key. Replace outdated copies on every endpoint. Unknown or repeated fields, duplicate pins, a revoked or expired key, or an expired policy fail verification. File mode and manual pins are mutually exclusive. Verification remains offline and cannot detect a newer policy or statement that was never provided.

The optional report must match the submitted inventory. Comparison uses the exact PURL and advisory ID. A contradictory `fixed` or `not_affected` statement is marked as a conflict against a version match. The original assessment and unevaluated components remain visible. Missing advisory matches remain unknown.

License expressions are opt-in. The existing single-label check stays unchanged by default. AND requires every operand, OR requires an allowed alternative. AND binds more tightly. Parentheses are supported, up to 64 tokens and 1,024 bytes. Unsupported identifiers, unknowns, WITH, multiple choices and malformed expressions require review and fail the explicit policy. Supported expression identifiers are `MIT ISC Zlib Apache-2.0 BSD-2-Clause BSD-3-Clause 0BSD MPL-2.0 Unlicense CC0-1.0 BSL-1.0 EPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later AGPL-3.0-only AGPL-3.0-or-later`. This is a label check. Choosing and documenting an alternative remains the operator’s responsibility.

Detailed collection adds direct package.json declarations and preserves explicit Syft links where both endpoints survive normalization. Transitive coverage can remain partial. Conversion re-reads output bytes and compares portable identities, strong component hashes and nonempty dependency edges before saving. Keep the original file for other evidence.
