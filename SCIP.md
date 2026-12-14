# Import a verified Java SCIP index

GRAI can consume an existing [scip-java](https://github.com/scip-code/scip-java/blob/main/docs/getting-started.md) protobuf index. Produce it in a trusted environment. Running the upstream indexer can invoke a project build. GRAI only reads the supplied files and its own approved Java source inventory.

## Trust and invocation

Obtain the SHA-256 of the exact manifest bytes through a trusted channel independent of the checkout and downloaded artifacts. A checksum bundled with an untrusted index cannot establish who produced it. Review the producer, build profile and source revision before accepting a new pin.

```sh
target/grai --repo /work/shop index --structure \
  --scip /artifacts/index.scip \
  --scip-manifest /artifacts/manifest.json \
  --scip-trust "$TRUSTED_MANIFEST_SHA256"
target/grai --repo /work/shop check
```

A failed import leaves the previous publication intact. Run plain `index` for local analysis. An unchanged snapshot can retain a verified import. Changed Java sources require a new verified artifact to restore imported bindings. Use `rebuild` to discard imported bindings and regenerate locally.

## Manifest v1

The trusted producer records the following JSON alongside the artifact. Replace placeholders with lowercase 64-digit SHA-256 values. Copy the project URI, tool version and ordered arguments exactly from SCIP metadata.

```json
{
  "version": 1,
  "scip_sha256": "<digest of index.scip>",
  "build_profile_sha256": "<digest of the reviewed build profile>",
  "project_root": "file:///ci/shop/",
  "tool": {"name": "scip-java", "version": "1.2.3", "arguments": ["index"]},
  "position_encoding": 2,
  "sources": {
    "src/main/java/shop/Basket.java": "<digest of this file's raw bytes>"
  }
}
```

The profile digest binds the operator's approved build settings, including JDK, compiler flags, dependencies and modules. The producer attests to these settings. GRAI cannot independently reproduce them from a protobuf file. Never place secrets in tool arguments. GRAI records digests and counts without copying the argument list into the report.

List every Java file selected by GRAI, including tests. Keys are exact project-relative paths with forward slashes. The index may cover a subset. Each document must match a unique selected path and any embedded source text must match byte for byte. The producer's URI is compared as metadata and never opened.

## Supported evidence

The [SCIP schema](https://github.com/scip-code/scip/blob/main/scip.proto) defines separate encodings for source files and positions. Import supports UTF-8 Java files, protocol 0, legacy and typed ranges, CRLF, LF and CR. Position values are 1 for UTF-8 bytes, 2 for UTF-16 code units and 3 for Unicode code points. Supply `position_encoding` when a producer omits it. An explicit pin must agree with every declared encoding. Invalid or split-character positions reject the import.

Only unambiguous project method definitions and references aligned with Java syntax can upgrade calls, constructor calls and method references. Conflicting bindings keep javac's result. Unsupported syntax, including raw Unicode escapes, may yield no upgrades. Class hierarchies remain javac-derived. The `scip` report counts covered documents, occurrences, matched definitions, confirmed bindings, upgrades and conflicts. These counts do not establish runtime dispatch or completeness.

Limits are 16 MiB per manifest or document, 128 MiB per index, 128 KiB of metadata, 1 MiB per occurrence and two million occurrences. Run `python3 tests/scip.py` after building to exercise isolated CLI fixtures.
