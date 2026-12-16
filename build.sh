#!/bin/bash
# Build the local Codex, Claude Code and Claude Desktop packages. All installation steps are deliberately separate.
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd -P)"
if [[ $# != 0 ]]; then
  echo "Usage: $0 (choose a Java or TypeScript project in chat after installation)" >&2
  exit 2
fi
cd "$root"
if [[ -z "${JAVA_HOME:-}" && -x /usr/libexec/java_home ]]; then
  JAVA_HOME="$(/usr/libexec/java_home -v 21 2>/dev/null || /usr/libexec/java_home)"
  export JAVA_HOME
fi
if ! command -v cargo >/dev/null && [[ -x target/toolchain/cargo/bin/cargo ]]; then
  export CARGO_HOME="$root/target/toolchain/cargo"
  export RUSTUP_HOME="$root/target/toolchain/rustup"
  export PATH="$CARGO_HOME/bin:$PATH"
fi
for tool in cargo mvn python3 node npm; do
  if ! command -v "$tool" >/dev/null; then
    echo "Missing $tool. See README.md for prerequisites." >&2
    exit 1
  fi
done
mkdir -p target/tmp
export TMPDIR="$root/target/tmp"
# Packages, tests and the path remapping below expect target/. Build there even
# when Cargo is configured to use another directory.
export CARGO_TARGET_DIR="$root/target"
# Keep private paths out of Rust diagnostics compiled into the desktop binary.
export CARGO_ENCODED_RUSTFLAGS="$(python3 - "$root" <<'PY'
import os, shlex, sys
flags = os.environ.get("CARGO_ENCODED_RUSTFLAGS")
options = flags.split("\x1f") if flags else shlex.split(os.environ.get("RUSTFLAGS", ""))
options += ["--remap-path-prefix=" + os.path.expanduser("~") + "=/home/user",
            "--remap-path-prefix=" + sys.argv[1] + "=/grai-build"]
print("\x1f".join(options))
PY
)"
# The compiler is embedded in the executable. Never use the project's node_modules.
npm ci --prefix typescript --ignore-scripts --no-audit --no-fund
test -s typescript/node_modules/typescript/lib/typescript.js
mvn -B -q package
cargo test --release --locked
# Copy the executable Cargo built. With a build target it lies under target/<triple>/.
binary="$(cargo build --release --locked --message-format=json-render-diagnostics | python3 -c '
import json, sys
binary = ""
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if message.get("reason") == "compiler-artifact" and message.get("target", {}).get("name") == "grai":
        binary = message.get("executable") or binary
print(binary)
')"
if [[ -z "$binary" || ! -x "$binary" ]]; then
  echo "Cargo reported no grai executable." >&2
  exit 1
fi
cp "$binary" target/grai.next
mv target/grai.next target/grai
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
if [[ "$(target/grai --version)" != "grai $version" ]]; then
  echo "target/grai does not report version $version." >&2
  exit 1
fi
python3 package.py
