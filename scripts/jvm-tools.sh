# Sourced by the packaging and integration checks. Keep host and reference
# builds on the same JDK and Maven versions.
java_major() {
  local java_bin="$1"
  [[ -x "$java_bin" ]] || return 1
  local raw
  raw="$("$java_bin" -version 2>&1 | awk -F'"' '/version/{print $2; exit}')"
  [[ -n "$raw" ]] || return 1
  if [[ "$raw" == 1.* ]]; then
    echo "${raw#1.}" | cut -d. -f1
  else
    echo "$raw" | cut -d. -f1 | cut -d- -f1
  fi
}

mvn_is_39_plus() {
  local bin="$1"
  [[ -x "$bin" ]] || return 1
  local ver major minor
  ver="$("$bin" -v 2>/dev/null | awk '/Apache Maven/{print $3; exit}')"
  [[ -n "$ver" ]] || return 1
  IFS='.' read -r major minor _ <<<"$ver"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  (( major > 3 || (major == 3 && minor >= 9) ))
}

CURRENT_JAVA_MAJOR=""
if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
  CURRENT_JAVA_MAJOR="$(java_major "$JAVA_HOME/bin/java" || true)"
fi
if [[ -z "$CURRENT_JAVA_MAJOR" || ! "$CURRENT_JAVA_MAJOR" =~ ^[0-9]+$ || "$CURRENT_JAVA_MAJOR" -lt 25 ]]; then
  if [[ -x /usr/libexec/java_home ]]; then
    DETECTED_JAVA_HOME="$(/usr/libexec/java_home -v 25 2>/dev/null || /usr/libexec/java_home -v 25+ 2>/dev/null || true)"
    if [[ -n "$DETECTED_JAVA_HOME" ]]; then
      export JAVA_HOME="$DETECTED_JAVA_HOME"
      export PATH="$JAVA_HOME/bin:$PATH"
    fi
  fi
fi

if [[ -z "${MVN_BIN:-}" ]]; then
  CANDIDATES=()
  if PATH_MVN="$(command -v mvn 2>/dev/null)"; then
    CANDIDATES+=("$PATH_MVN")
  fi
  CANDIDATES+=(
    "$HOME/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
    "/Applications/IntelliJ IDEA.app/Contents/plugins/maven-plugin/lib/maven3/bin/mvn"
  )
  if [[ -d "$HOME/.m2/wrapper/dists" ]]; then
    while IFS= read -r wrapper_mvn; do
      [[ -n "$wrapper_mvn" ]] && CANDIDATES+=("$wrapper_mvn")
    done < <(find "$HOME/.m2/wrapper/dists" -maxdepth 5 -path "*apache-maven-3.9*" -name mvn -type f 2>/dev/null | sort -r)
  fi

  for cand in "${CANDIDATES[@]}"; do
    if mvn_is_39_plus "$cand"; then
      MVN_BIN="$cand"
      break
    fi
  done

  if [[ -z "${MVN_BIN:-}" ]]; then
    echo "ERROR: Maven >= 3.9 is required to build JVM connector modules (set MVN_BIN or install Maven 3.9+)." >&2
    exit 1
  fi
fi
