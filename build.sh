#!/bin/bash
# Build the local Codex, Claude Code and Claude Desktop packages. All installation steps are deliberately separate.
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd -P)"
if [[ $# != 0 ]]; then
  echo "Usage: $0 (choose a Java project in chat after installation)" >&2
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
for tool in cargo mvn python3; do
  if ! command -v "$tool" >/dev/null; then
    echo "Missing $tool. See README.md for prerequisites." >&2
    exit 1
  fi
done
mkdir -p target/tmp
export TMPDIR="$root/target/tmp"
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
mvn -B -q package
cargo test --release --locked
cargo build --release --locked
cp target/release/grai target/grai.next
mv target/grai.next target/grai
python3 package.py
