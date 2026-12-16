# Import a verified Java or TypeScript SCIP index

GRAI accepts a protobuf index produced by [scip-java](https://github.com/scip-code/scip-java/blob/main/docs/getting-started.md) or [scip-typescript](https://github.com/sourcegraph/scip-typescript). Produce it in a trusted environment. Running the upstream indexer can invoke a project build. GRAI reads the supplied files and uses its own approved source inventory. It never invokes either indexer.

## Trust and invocation

Obtain the SHA-256 of the exact manifest bytes through a trusted channel independent of the checkout and downloaded artifacts. A checksum bundled with an untrusted index cannot establish who produced it. Review the producer, build profile and source revision before accepting a new pin.

```sh
target/grai --repo /work/shop index --structure \
  --scip /artifacts/index.scip \
  --scip-manifest /artifacts/manifest.json \
  --scip-trust "$TRUSTED_MANIFEST_SHA256"
target/grai --repo /work/shop check
```

A failed import leaves the previous publication intact. Run plain `index` for local analysis. An unchanged snapshot can retain a verified import. Changed sources or TypeScript settings require a new verified artifact to restore imported bindings. Use `rebuild` to discard imported bindings and regenerate locally.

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

The profile digest binds the operator's approved build settings, including compiler version, flags, dependencies and modules. The producer attests to these settings. GRAI cannot independently reproduce them from a protobuf file. Never place secrets in tool arguments. GRAI records digests and counts without copying the argument list into the report.

List every Java and TypeScript file selected by GRAI, including tests. A mixed checkout needs the entire selected source inventory even when importing evidence for one language. Keys are exact project-relative paths with forward slashes. The index may cover a subset. Each document must match a unique selected path and any embedded source text must match byte for byte. The producer's URI is compared as metadata and never opened.

## TypeScript manifests

For TypeScript, change the tool and inventory in the example above. Keep every other required field. The [indexer metadata](https://github.com/sourcegraph/scip-typescript/blob/main/src/main.ts) supplies the npm package version and arguments. Use the actual values from the index.

```json
{
  "tool": {"name": "scip-typescript", "version": "0.6.2", "arguments": []},
  "position_encoding": 2,
  "sources": {
    "src/price.ts": "<digest of source>",
    "src/Cart.tsx": "<digest of source>"
  },
  "configs": {
    "tsconfig.json": "<digest of compiler settings>"
  }
}
```

Pin the raw bytes of every selected `tsconfig*.json` under `configs`. Omit the map if there are none. Java imports omit this field. The [TypeScript indexer](https://github.com/sourcegraph/scip-typescript/blob/main/src/ProjectIndexer.ts) labels `.ts`, `.mts` and `.cts` documents `TypeScript`, and `.tsx` documents `TypeScriptReact`. A missing or incompatible language, wrong extension, or path outside the inventory rejects the import. Produce an index restricted to the supported files. JavaScript, generated files excluded by GRAI and dependencies under `node_modules` cannot supply project evidence.

## Supported evidence

The [SCIP schema](https://github.com/scip-code/scip/blob/main/scip.proto) defines separate encodings for source files and positions. Import supports UTF-8 sources, protocol 0, legacy and typed ranges, CRLF, LF and CR. Position values are 1 for UTF-8 bytes, 2 for UTF-16 code units and 3 for Unicode code points. Supply `position_encoding` when a producer omits it. An explicit pin must agree with every declared encoding. Invalid or split-character positions reject the import.

Java evidence must match unambiguous method names at declarations, calls, constructor calls and method references. Raw Java Unicode escapes can prevent a match.

TypeScript evidence must match the exact identifier tokens reported by the compiler at both declaration and use. Named functions, methods and callable variables support [method and term descriptors](https://github.com/sourcegraph/scip-typescript/blob/main/src/Descriptor.ts) for calls and references. Synthetic modules, constructors, renamed imports and computed names without a matching identifier keep their local bindings.

Conflicting evidence preserves the local compiler result. Class hierarchies remain compiler-derived. The `scip` report counts covered documents, occurrences, matched definitions, confirmed bindings, upgrades and conflicts. These counts do not establish runtime dispatch or completeness.

Limits are 16 MiB per manifest or document, 128 MiB per index, 128 KiB of metadata, 1 MiB per occurrence and two million occurrences. Run `python3 tests/scip.py` after building to exercise isolated CLI fixtures.
