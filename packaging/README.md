# SDL-free SDK archive

## v0.12.0 SDK package

The v0.12.0 SDK is built from exact clean source as
`genewhip-0.12.0-sdk-diagnostic-darwin-arm64.tar.gz`. It contains the installed C
API, static core, CMake package files, diagnostic runner/validator, consumer
example, notices, metadata and checksums, and no admitted game corpus. Package
version 0.12.0 is independent of the source API version (it carries API 13) and the
`genewhip-input-log 1` format. The archive is native macOS arm64, unsigned and
unnotarized. The 0.12.0 desktop archive is a separate download. A checksum
identifies bytes and does not authenticate a publisher.

<a id="v02-build-core"></a>

## Build with the SDL-free SDK

The SDK archive has no SDL dependency. Before running anything from a downloaded archive, check its provenance, for example with `gh attestation verify "$ARTIFACT_DIR/$SDK_ARCHIVE" --repo szTheory/genewhip`. This command then verifies and extracts the exact archive and builds its external C/C++ consumer using only the relocated package bytes. Prerequisites: a trusted checkout of the same release, the exact SDK archive/receipt/sidecar, CMake 3.27 or newer, Ninja, and C17/C++11 compilers. No network or developer cache is used.

```sh
python3 -I "$CHECKOUT/tests/package/docs_commands.py" --verify-local \
  --local-artifacts "$ARTIFACT_DIR" --archive "$SDK_ARCHIVE" --role sdk --version 0.12.0
cd "$ARTIFACT_DIR"
shasum -a 256 -c "$ARTIFACT_DIR/$SDK_ARCHIVE.sha256"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARTIFACT_DIR/$SDK_ARCHIVE" -C "$EXTRACT_DIR"
SDK_DIR="$EXTRACT_DIR/${SDK_ARCHIVE%.tar.gz}"
cmake -S "$SDK_DIR/share/genewhip/consumer" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_PREFIX_PATH="$SDK_DIR" \
  -DGW_ROM="$SDK_DIR/share/genewhip/diagnostic.bin"
cmake --build "$BUILD_DIR"
ctest --test-dir "$BUILD_DIR" --output-on-failure --no-tests=error
```

The optional desktop runner is a separate path. It needs the reviewed pinned SDL3 3.4.18 archive (SHA-256 `9c75cf16330322c217dedd2e0609f1124f1b54b8633e763467b4684d0f4334a3`) or network access to fetch those exact bytes. Evidence tools additionally need Python 3.11 and the declared CMake tool targets. The core-only commands above do not use that toolchain or network. For a packaged SDK consumer, the archive's external C/C++ project is under `share/genewhip/consumer`; the embed guide builds it against the exact extracted install prefix.

To check the checksum and extract an archive without building the consumer:

<a id="sdk-local-verify-extract"></a>

```sh
cd "$ARTIFACT_DIR"
shasum -a 256 -c "$SDK_ARCHIVE.sha256"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARTIFACT_DIR/$SDK_ARCHIVE" -C "$EXTRACT_DIR"
```

The archive itself contains the checked `metadata.json` and complete `checksums.json`. The offline CMake consumer uses `Genewhip::core` and the public C++ header; the package smoke relocates the install prefix, runs the diagnostic and the consumer tests, and checks the exact inventory and source identity. To build a fresh SDK archive of this version from a clean, committed checkout of its source, set `ARTIFACT_DIR` to the output directory:

<a id="sdk-package-smoke"></a>

```sh
python3 -I scripts/package_sdk.py --release-version 0.12.0 \
  --source-sha "$(git rev-parse HEAD)" --output-dir "$ARTIFACT_DIR"
```

The build runs on macOS arm64 and needs CMake 3.27+, C17/C++11 compilers, Python 3.8+, and Git. It writes new local bytes and does not change a published release. It does not claim two-clean-build byte reproducibility. The checked-in example and API contract are in [`tests/consumer`](../tests/consumer) and [`docs/core.md`](../docs/core.md).

## Earlier SDK releases (historical)

The published v0.2.0 SDK artifact carries API 4 and the original diagnostic, not admitted game ROMs. It is native macOS arm64, unsigned and unnotarized, and was exercised on macOS 26.6.2; no older deployment target or other OS/architecture is claimed for it.

The preserved published v0.1.0 SDK path downloads that complete release inventory and selects the SDK archive by its inventory entry:

```sh
gh release download v0.1.0 --repo szTheory/genewhip --dir "$ARTIFACT_DIR"
SDK_ARCHIVE="$(python3 -c 'import json,os; d=json.load(open(os.path.join(os.environ["ARTIFACT_DIR"],"inventory.json"))); print(next(n for n in d["assets"] if "sdk-diagnostic" in n and n.endswith(".tar.gz")))')"
```

The original project MIT notice and upstream ymfm/SingleStepTests notices are retained in the package. Do not strip or replace those notices. No upstream vector corpus, decoder, LGPL implementation, private ROM/save data, or local logs are included.
