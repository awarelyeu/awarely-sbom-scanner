"""Build deterministic release archives from an explicit version and revision."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unicodedata
import uuid

parser = argparse.ArgumentParser()
parser.add_argument("version")
parser.add_argument("--author", help="explicit name for the binary SBOM")
args = parser.parse_args()
version = args.version
if args.author is not None and (not args.author.strip() or len(args.author.encode()) > 120 or
                                any(unicodedata.category(c) in ("Cc", "Cf") for c in args.author)):
    raise SystemExit("Invalid SBOM author")
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?", version):
    raise SystemExit("Invalid release version")
source = Path(__file__).resolve().parents[1]
os.chdir(source)
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


def check_source():
    if (subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"]) or
            subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != revision):
        raise SystemExit("Package from a clean, unchanged Git checkout")
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and (
            os.environ.get("GITHUB_REF_NAME") != version or os.environ.get("GITHUB_SHA") != revision):
        raise SystemExit("Release tag or commit differs from the checked-out build")


check_source()
epoch = int(subprocess.check_output(["git", "show", "-s", "--format=%ct", "HEAD"], text=True))
timestamp = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
go_version = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
if go_version != "go1.27.5":
    raise SystemExit("Release toolchain must be go1.27.5")
goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
dest = source / "dist"
dest.mkdir(exist_ok=True)
notices = {"licenses/GO-LICENSE.txt": (goroot / "LICENSE").read_bytes()}
for name in ["PATENTS"]:
    if (goroot / name).is_file(): notices["licenses/GO-" + name + ".txt"] = (goroot / name).read_bytes()
for path in sorted((goroot / "src").rglob("LICENSE")):
    if "testdata" not in path.parts:
        notices["licenses/go-" + str(path.relative_to(goroot / "src")).replace("/", "_") + ".txt"] = path.read_bytes()
archives = []
for arch in ["amd64", "arm64"]:
    binary = dest / ("awarely-scan_linux_" + arch)
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch, "GOTOOLCHAIN": "local"}
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X main.version={version}", "-o", str(binary), "./cmd/awarely-scan"], env=env, check=True)
    content = binary.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"timestamp": timestamp, "lifecycles": [{"phase": "build"}],
                         "tools": {"components": [{"type": "application", "name": "awarely-scan release packager", "version": revision}]},
                         "component": {"type": "application", "name": "awarely-scan", "version": version, "bom-ref": "scanner",
                                      "manufacturer": {"name": "Awarely contributors"},
                                      "supplier": {"name": "Awarely"},
                                      "purl": "pkg:github/awarelyeu/awarely-sbom-scanner@" + version,
                                      "externalReferences": [{"type": "vcs", "url": "https://github.com/awarelyeu/awarely-sbom-scanner/commit/" + revision}],
                                      "hashes": [{"alg": "SHA-256", "content": digest}]},
                         "properties": [{"name": "awarely:source-revision", "value": revision},
                                        {"name": "awarely:sbom-type", "value": "build"},
                                        {"name": "awarely:sbom-type-origin", "value": "collection"},
                                        {"name": "awarely:timestamp-basis", "value": "source-commit-time"},
                                        {"name": "awarely:target", "value": "linux/" + arch},
                                        {"name": "awarely:third-party-go-modules", "value": "none"}]},
            "components": [{"type": "framework", "name": "stdlib", "bom-ref": "stdlib", "description": "Go runtime and standard library", "version": go_version.removeprefix("go"),
                            "purl": "pkg:golang/stdlib@" + go_version.removeprefix("go"),
                            "externalReferences": [
                                {"type": "vcs", "url": "https://go.googlesource.com/go/+/refs/tags/" + go_version},
                                {"type": "license", "url": "https://raw.githubusercontent.com/golang/go/" + go_version + "/LICENSE",
                                 "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(notices["licenses/GO-LICENSE.txt"]).hexdigest()}]}],
                            "properties": [{"name": "awarely:missing-evidence", "value": "unknown, not inferred"},
                                           {"name": "awarely:go-license", "value": "BSD-3-Clause; see bundled notices for additional licenses"},
                                           {"name": "awarely:coverage", "value": "aggregate toolchain component; bundled notices included"}]}],
            "dependencies": [{"ref": "scanner", "dependsOn": ["stdlib"]}],
            "compositions": [{"aggregate": "incomplete"}]}
    if args.author:
        sbom["metadata"]["authors"] = [{"name": args.author.strip()}]
    else:
        sbom["metadata"]["properties"].append({"name": "awarely:author-status", "value": "not-declared"})
    # Identical release inputs must produce byte-identical archives.
    identity = "urn:awarely:binary-sbom:" + json.dumps(sbom, sort_keys=True, separators=(",", ":"))
    sbom["serialNumber"] = uuid.uuid5(uuid.NAMESPACE_URL, identity).urn
    document = (json.dumps(sbom, indent=2) + "\n").encode()
    # Keep both digests outside the SBOM to avoid hashing a self-reference.
    # The existing release attestation covers all three archive members.
    binding = (json.dumps({
        "schemaVersion": 1, "name": "awarely-scan", "release": version,
        "gitCommit": revision, "target": "linux/" + arch,
        "artifactSha256": digest, "sbomSha256": hashlib.sha256(document).hexdigest(),
    }, indent=2) + "\n").encode()
    # Validate exactly the archived bytes using a native build, including when cross-compiling.
    with tempfile.TemporaryDirectory() as folder:
        candidate = Path(folder) / "binary-sbom.cdx.json"
        candidate.write_bytes(document)
        receipt = Path(folder) / "sbom-binding.json"
        receipt.write_bytes(binding)
        subprocess.run(["go", "run", "-trimpath", "./cmd/awarely-scan", "validate", "--input", str(candidate),
                        "--artifact", str(binary), "--binding", str(receipt)],
                       env={**os.environ, "GOARCH": "", "GOOS": "", "CGO_ENABLED": "0", "GOTOOLCHAIN": "local", "GOPROXY": "off"},
                       check=True)
    members = {"awarely-scan": content, "binary-sbom.cdx.json": document,
               "sbom-binding.json": binding,
               "SHA256SUMS": (digest + "  awarely-scan\n").encode(), **notices}
    for name in ["LICENSE", "NOTICE", "README.md", "SECURITY.md", "CONTRIBUTING.md", "THIRD_PARTY_NOTICES.md", "docs/coverage.md", "docs/api.md", "docs/releases.md", "docs/roadmap.md", "docs/diagnostics.md", "internal/diagnostics/catalog.json"]:
        members[name] = (source / name).read_bytes()
    archive = dest / f"awarely-scan_{version}_linux_{arch}.tar.gz"
    with archive.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed, tarfile.open(fileobj=compressed, mode="w") as tar:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name == "awarely-scan" else 0o644
            info.mtime = epoch
            tar.addfile(info, io.BytesIO(data))
    archives.append(archive)
    print(f"Built {archive.name} ({archive.stat().st_size} bytes)")
check_source()
(dest / "SHA256SUMS").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in archives))
