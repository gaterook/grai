package com.gaterook.connectors.ssh;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Paths on the SSH host as the file tools take them (docs/ssh.md, "Files"): absolute POSIX paths, checked and
 * normalized as text before anything is sent, and the names GateRook never reads or writes.
 *
 * <p>{@code .} and {@code ..} segments are resolved as text ({@code /srv/app/../data} is {@code /srv/data}); the host
 * never sees them, so a symbolic link in the path can't lead {@code ..} anywhere else. The file tools follow no links
 * at all ({@link RemoteFiles}), so the name checked here is the name of the file that is opened.
 *
 * <p>The credential names are a backstop, not the boundary: {@code ssh_read_file} waits for a person by default. They
 * cover what holds keys and secrets more often than not, at least what {@code s3_read_object} refuses: private keys and
 * key stores, {@code .env} settings, credentials, tokens and passwords, Terraform state, kubeconfigs, password hashes,
 * shell histories and the folders that hold such files ({@code .ssh}, {@code .gnupg}, {@code .aws}, {@code .kube}, …).
 */
final class RemotePaths {

  /** {@code PATH_MAX} of Linux. */
  static final int MAX_PATH = 4096;

  /** {@code NAME_MAX}: the longest name of one segment, in bytes. */
  static final int MAX_NAME_BYTES = 255;

  /** Suffixes of copies that editors, package managers and people leave next to a file. */
  private static final List<String> COPIES = List.of("~", ".bak", ".old", ".orig", ".backup", ".save", ".swp",
      ".tmp", ".rpmsave", ".rpmnew", ".dpkg-old", ".dpkg-dist", ".dpkg-new", "-");

  /** Extensions of key files, key stores, encrypted vaults and state that hold credentials. */
  private static final Pattern KEY_FILE = Pattern.compile(
      ".*\\.(pem|key|p12|pfx|p8|jks|keystore|bks|ppk|kdbx|kdb|keytab|gpg|pgp|ovpn)$");

  private static final Pattern SSH_KEY = Pattern.compile(
      "id_(rsa|dsa|ecdsa|ed25519|xmss)(_sk)?([._-].*)?|.*[._-](rsa|dsa|ecdsa|ed25519)(_sk)?|ssh_host_.*_key");

  private static final Pattern TOKEN = Pattern.compile("(^|.*[._-])tokens?($|[._-].*)");

  private static final Pattern PRIVATE_KEY = Pattern.compile(".*(private[-_.]?key|privkey).*");

  /** Names that hold credentials, settings with secrets or password hashes. */
  private static final Set<String> NAMES = Set.of(".netrc", "_netrc", ".pgpass", ".my.cnf", ".mylogin.cnf", ".npmrc",
      ".yarnrc", ".yarnrc.yml", ".pypirc", ".dockercfg", ".boto", ".s3cfg", ".terraformrc", "terraform.rc",
      ".gitcookies", "rclone.conf", "wallet.dat", ".histfile", ".history", "shadow", "gshadow", "master.passwd",
      "spwd.db", "k3s.yaml", "rke2.yaml");

  /** Folders whose files hold keys and credentials more often than not, wherever they are. */
  private static final Set<String> FOLDERS = Set.of(".ssh", ".gnupg", ".password-store", ".aws", ".azure", ".kube",
      ".docker", ".oci", ".terraform.d", "kubernetes.io~secret");

  /** What {@code ssh_read_file} may read in {@code .ssh}: public keys and the files that only name hosts and keys. */
  private static final Pattern SSH_PUBLIC = Pattern.compile(".*\\.pub|known_hosts(\\.old)?|authorized_keys2?|config");

  private RemotePaths() {}

  /**
   * {@code path} as the tools use it: absolute, its {@code .} and {@code ..} segments resolved as text ({@code ..} at
   * the root stays there), empty segments and a trailing slash dropped.
   *
   * @param field the argument's name, for the message
   */
  static String normalize(String path, String field) throws ToolRefusal {
    if (path == null || path.isEmpty()) {
      throw new ToolRefusal("path-invalid", field + " is empty: give an absolute path such as /etc/nginx/nginx.conf.",
          null);
    }
    if (path.length() > MAX_PATH) {
      throw new ToolRefusal("path-invalid", field + " is longer than " + MAX_PATH + " characters.", null);
    }
    if (!path.startsWith("/")) {
      throw new ToolRefusal("path-invalid", field + " must be an absolute path that starts with /, such as "
          + "/etc/nginx/nginx.conf: relative paths are refused.", null);
    }
    for (int i = 0; i < path.length(); ) {
      int c = path.codePointAt(i);
      if (Character.isSurrogate(path.charAt(i)) && Character.charCount(c) == 1) {
        throw new ToolRefusal("path-invalid", field + " isn't valid Unicode.", null);
      }
      if (invisible(c)) {
        throw new ToolRefusal("path-invalid", field + " has a control or invisible character at position " + (i + 1)
            + ": an approver must see every character of the path.", null);
      }
      if (c == '\\') {
        throw new ToolRefusal("path-invalid", field + " has a backslash, which GateRook doesn't send in a path.", null);
      }
      i += Character.charCount(c);
    }
    Deque<String> segments = new ArrayDeque<>();
    for (String segment : path.split("/")) {
      if (segment.isEmpty() || segment.equals(".")) {
        continue;
      }
      if (segment.equals("..")) {
        segments.pollLast();
        continue;
      }
      if (segment.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
        throw new ToolRefusal("path-invalid", "A name in " + field + " is longer than " + MAX_NAME_BYTES + " bytes.",
            null);
      }
      segments.addLast(segment);
    }
    return segments.isEmpty() ? "/" : "/" + String.join("/", segments);
  }

  /**
   * A character an approver can't see as itself: controls (C0, DEL, C1), format characters (zero-width ones,
   * direction overrides) and the Unicode line and paragraph separators.
   */
  static boolean invisible(int c) {
    int type = Character.getType(c);
    return Character.isISOControl(c) || type == Character.FORMAT || type == Character.LINE_SEPARATOR
        || type == Character.PARAGRAPH_SEPARATOR;
  }

  /** The folder of a normalized path: {@code /etc} of {@code /etc/hosts}, {@code /} of {@code /etc}. */
  static String parent(String normalized) {
    int slash = normalized.lastIndexOf('/');
    return slash <= 0 ? "/" : normalized.substring(0, slash);
  }

  /** The last segment of a normalized path, {@code ""} for the root. */
  static String name(String normalized) {
    return normalized.substring(normalized.lastIndexOf('/') + 1);
  }

  /** {@code /proc}, {@code /sys} and {@code /dev}: kernel views and devices, never regular files to read or write. */
  static boolean pseudo(String normalized) {
    for (String root : List.of("/proc", "/sys", "/dev")) {
      if (normalized.equals(root) || normalized.startsWith(root + "/")) {
        return true;
      }
    }
    return false;
  }

  /**
   * What the file at {@code normalized} holds more often than not when its name or folder says it holds keys or
   * credentials ({@code "SSH keys"}, {@code ".env settings"}), or {@code null}.
   *
   * @param write for a write: in {@code .ssh} nothing at all, not even a public key or {@code authorized_keys}
   */
  static String credential(String normalized, boolean write) {
    String lower = normalized.toLowerCase(Locale.ROOT);
    String[] segments = lower.substring(1).split("/");
    if (segments.length == 0 || segments[0].isEmpty()) {
      return null;
    }
    String name = segments[segments.length - 1];
    for (int i = 0; i < segments.length - 1; i++) {
      String folder = segments[i];
      if (folder.equals(".ssh")) {
        if (write || !SSH_PUBLIC.matcher(name).matches() || i < segments.length - 2) {
          return "SSH keys (in .ssh)";
        }
        continue;
      }
      if (FOLDERS.contains(folder)) {
        return "keys or credentials (in " + folder + ")";
      }
      if (folder.equals(".config") && i + 1 < segments.length - 1
          && List.of("gcloud", "gh", "hub", "rclone").contains(segments[i + 1])) {
        return "keys or credentials (in .config/" + segments[i + 1] + ")";
      }
      if (folder.equals("private") && i > 0 && (segments[i - 1].equals("ssl") || segments[i - 1].equals("tls"))) {
        return "private keys (in " + segments[i - 1] + "/private)";
      }
      if (folder.equals("secrets") && i > 0 && segments[i - 1].equals("run")) {
        return "secrets (in run/secrets)";
      }
      if (folder.equals("keyrings") && i > 1 && segments[i - 1].equals("share")) {
        return "keys (in a keyring)";
      }
    }
    if (lower.startsWith("/etc/kubernetes/") && name.endsWith(".conf")) {
      return "a kubeconfig";
    }
    String n = withoutCopySuffix(name);
    if (n.startsWith(".env") || n.endsWith(".env")) {
      return ".env settings";
    }
    if (SSH_KEY.matcher(n).matches()) {
      return "SSH keys";
    }
    if (n.endsWith(".tfstate") || n.endsWith(".tfstate.backup")) {
      return "Terraform state";
    }
    if (n.startsWith("kubeconfig") || n.endsWith(".kubeconfig")) {
      return "a kubeconfig";
    }
    if (KEY_FILE.matcher(n).matches() || PRIVATE_KEY.matcher(n).matches()) {
      return "keys";
    }
    if (n.contains("credential")) {
      return "credentials";
    }
    if (n.contains("secret")) {
      return "secrets";
    }
    if (n.contains("password") || n.contains("vault_pass") || n.contains("vault-pass")
        || (n.contains("passwd") && !n.equals("passwd"))) {
      return "passwords";
    }
    if (TOKEN.matcher(n).matches()) {
      return "a token";
    }
    if (NAMES.contains(n)) {
      return n.contains("shadow") || n.contains("passwd") || n.equals("spwd.db") ? "password hashes"
          : "credentials";
    }
    if (n.endsWith("_history")) {
      return "a shell history, where typed passwords end up";
    }
    return null;
  }

  /** {@code id_ed25519} of {@code id_ed25519.bak}, {@code shadow} of {@code shadow-}: a copy is what it copies. */
  private static String withoutCopySuffix(String name) {
    String n = name;
    boolean again = true;
    while (again && n.length() > 1) {
      again = false;
      for (String suffix : COPIES) {
        if (n.endsWith(suffix) && n.length() > suffix.length()) {
          n = n.substring(0, n.length() - suffix.length());
          again = true;
        }
      }
    }
    return n;
  }
}
