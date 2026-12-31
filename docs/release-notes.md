# v0.18.0 — Offline trust, license policies and graph checks

- Select an organization trust file with key revocation and expiry for OpenVEX. Compare signed statements with an existing check using `--report`. The scanner verdict is preserved.
- Opt in to supported SPDX AND/OR expressions using `--license-expressions` with an explicit allowlist.
- Retain explicit relationships with `syft --details`, add direct package.json declarations and recheck portable identities, component digests and edges on conversion.
- Default collection, Monitor requests and Jenkins thresholds stay unchanged. See [policy examples](https://github.com/awarelyeu/awarely-sbom-scanner/blob/v0.18.0/docs/api.md#organization-policy).

# v0.17.0 — Component and archive evidence

- Keep declared manufacturer and supplier names, version-matched CPEs and public npm tarball references locally with `import --details`. Ambiguous installations stay unknown.
- Check HTTPS distribution SHA-2 with `inspect --require distributionHash`. Component hash checks remain separate. Supported two-license expressions always require manual review.
- Include the scanner source revision, Go source and bundled Go license file digest in the binary SBOM. The aggregate Go component remains partial.
- Default collection, Monitor requests and exit codes are unchanged. See [offline review](https://github.com/awarelyeu/awarely-sbom-scanner/blob/v0.17.0/docs/api.md#offline-review).

# v0.16.0 — Offline SBOM evidence and signed OpenVEX

- Keep resolvable local dependency edges across supported package ecosystems with `import --details`.
- Check required fields and document age in CI using `inspect --require version,purl --max-age-days 90`.
- Verify detached Ed25519 signatures and issuer pins with the new offline `vex` command. Review statements separately from scan results.
- Preserve SHA-256, SHA-384 and SHA-512 component hashes in the supported CycloneDX and SPDX 3.0.1 conversion profile. Keep the original document because conversion is lossy.
- Default collection, API requests, Jenkins exit codes and severity thresholds stay unchanged. See [offline review](docs/api.md#offline-review) for limits.

# v0.15.0 — Offline SBOM validation and document metadata

- Check the inventory profile of a CycloneDX JSON 1.4–1.7 file locally with `awarely-scan validate --input FILE`. Invalid component identities or unresolved references can now stop an import. Validation covers the inventory fields and does not verify authenticity.
- New exports have a document UUID, revision, generation context and an optional `--author`. Normalization creates a new document. The document author and UUID stay out of API requests.
- Distinguish source manifests, build inventories and installed packages. Explicit Analysed and Runtime declarations from imported documents remain unverified. Ambiguous inputs report an unknown type.
- Check results can retain EUVD identifiers that have no CVE alias. Existing API requests and exit codes remain compatible.
- New archives include `sbom-binding.json`. Use [offline release verification](releases.md#check-the-build-sbom) to detect a changed SBOM or a binary from another build.
- Optional `app --details`, `inspect`, `assess` and `convert` support local dependency review, license allowlists, coverage decisions and limited SPDX 3.0.1 interchange. See [limits](api.md#offline-review).
- Offline binding verification accepts an optional P-256 signature and an independently trusted public key. Public CLI archives use the existing GitHub provenance.

# v0.14.0 — Large inventories and concurrent syncs

Collect or import up to 50,000 component entries locally within 40 MiB. Organizations enabled for the large inventory pilot can transfer larger snapshots and verify compressed check results. Default Monitor limits remain unchanged. Review [the request and storage limits](api.md#large-inventory-pilot) before a large sync.

Concurrent syncs back off on temporary contention and reuse the original revision and idempotency key. A conflicting source revision still requires review. Incomplete results and components without an assessment remain explicit.

# v0.13.0 — Scheduled Linux host inventory

Enable a systemd service with a source-scoped Scanner credential. The official binary collects all installed packages and the booted kernel, checks the source revision, and syncs after package changes, boot and every six hours. The status command shows the last accepted receipt and most recent attempt. Linux amd64 and arm64 binaries use Go 1.27.5.

# v0.12.0 — NuGet and Go CVE checks

NuGet/.NET package libraries and Go modules can now be assessed through the Monitor API and the Jenkins integration. The service uses typed package advisories, exact ecosystem identities, NuGet version ordering and Go SemVer/pseudo-version ordering. Unknown versions or advisory syntax remain explicit coverage gaps; product-level findings never become version-confirmed policy failures. Go toolchain/stdlib assessment remains outside the module check.

Guided option 5 and the English/Romanian guides explain how to prepare dependency files, check an inventory and rescan after remediation. The managed Syft version remains 1.54.1. No new credentials, build execution or installation permissions are introduced.

# v0.11.0 — Clear progress and safe diagnostics

Collection and API commands show progress, waiting messages, timings and bounded check summaries. Optional `--verbose` explains cache verification and tool isolation. A payload-free v1 diagnostic-code interface lets Jenkins show specific recovery guidance without forwarding raw output. Existing exit codes, JSON artifacts, consent, pin verification and API behavior are preserved. Syft remains 1.54.1.

# Awarely Scan v0.10.1 — updated Go runtime

This patch rebuilds the Linux amd64 and arm64 scanner with Go 1.27.2, which includes security fixes to the Go runtime and standard library. The vulnerability check runs against the new toolchain before release. See the [official Go release notes](https://go.dev/doc/devel/release#go1.27.2).

Collection, API operations, update verification and managed Syft 1.54.1 retain their behavior. There are no additional Go module dependencies. Existing installations can run `awarely-scan update --check`, then `awarely-scan update` to install the verified release.

The English and Romanian guides also describe configuration-only validation, configurable policy outcomes and build comparison in the separately versioned [Jenkins plugin](https://github.com/jenkinsci/awarely-scan-plugin). These plugin features are delivered in its own release.

[English guide](https://github.com/awarelyeu/awarely-sbom-scanner/blob/main/docs/how-to.md) · [Ghid în română](https://github.com/awarelyeu/awarely-sbom-scanner/blob/main/docs/how-to.ro.md)
