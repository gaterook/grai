package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The commands of the file tools (docs/ssh.md, "Files"): three fixed POSIX shell scripts, run as
 * {@code sh -c '<script>' <name> '<argument>'…}. Every value (a path, a pattern, a hash, a number) reaches the host as
 * one single-quoted positional argument ({@link ShellQuote}) and never as part of the script, so the line that runs is
 * the same text for every call but its last words, and the approver reads it whole.
 *
 * <p>No symbolic link is followed: every segment of a path is checked with {@code [ -L ]} before the file is opened
 * and again after, and a file is read through the descriptor that was checked. A write goes to a temporary file in the
 * same folder ({@code mktemp}), which then replaces the file with {@code mv} (one {@code rename}) or, for a new file,
 * is linked into place with {@code ln}, which fails when the name exists: either the whole new file is there or none
 * of it. The scripts need {@code stat} (GNU, BusyBox or BSD), {@code readlink}, {@code head}, {@code tail}, {@code wc},
 * {@code id}, {@code mktemp}, {@code ln}, {@code mv}, {@code chmod} and, for a replacement, one of {@code sha256sum},
 * {@code shasum}, {@code sha256} or {@code openssl}.
 */
final class RemoteFiles {

  /** What the scripts print on stderr before their own lines. */
  static final String LINK = "GATEROOK_LINK:";
  static final String FILE = "GATEROOK_FILE:";
  static final String ID = "GATEROOK_ID:";
  static final String DIR = "GATEROOK_DIR:";
  static final String MORE = "GATEROOK_MORE:";
  static final String WRITTEN = "GATEROOK_WRITTEN:";

  /** Entries {@code ssh_list_dir} looks at before it stops, whatever its pattern matched. */
  static final int MAX_SEEN = 20_000;

  /** The segments of {@code $1}, each checked as a link: exit 41, its target on stdout. */
  private static final String LINKS = """
      gr_links() {
        gr_p=; gr_r=${1#/}
        while [ -n "$gr_r" ]; do
          case $gr_r in */*) gr_c=${gr_r%%/*}; gr_r=${gr_r#*/} ;; *) gr_c=$gr_r; gr_r= ;; esac
          gr_p=$gr_p/$gr_c
          if [ -L "$gr_p" ]; then printf 'GATEROOK_LINK:%s\\n' "$gr_p" >&2; readlink -- "$gr_p"; exit 41; fi
        done
      }
      """;

  /** One file's facts: device, inode, size, mode, links, uid, gid, mtime | mtime | ctime | owner | group. */
  private static final String STAT = """
      gr_stat() {
        stat -c '%d:%i:%s:%f:%h:%u:%g:%Y|%y|%z|%U|%G' -- "$1" 2>/dev/null \\
          || stat -f '%d:%i:%z:%Xp:%l:%u:%g:%m|%Fm|%Fc|%Su|%Sg' -- "$1" 2>/dev/null
      }
      """;

  static final String LIST_SCRIPT = """
      LC_ALL=C; export LC_ALL
      d=$1; depth=$2; pat=$3; max=$4
      { [ -e "$d" ] || [ -L "$d" ]; } || exit 43
      [ -d "$d" ] || exit 44
      { [ -r "$d" ] && [ -x "$d" ]; } || exit 45
      gr_stat() {
        stat -c '%f:%s:%Y:%u:%g:%h|%U|%G' -- "$1" 2>/dev/null \\
          || stat -f '%Xp:%z:%m:%u:%g:%l|%Su|%Sg' -- "$1" 2>/dev/null
      }
      gr_n=0; gr_seen=0
      gr_entry() {
        gr_seen=$((gr_seen + 1))
        [ "$gr_seen" -le %SEEN% ] || { printf 'GATEROOK_MORE:seen\\n' >&2; exit 0; }
        if [ -n "$pat" ]; then case ${1##*/} in $pat) ;; *) return 0 ;; esac; fi
        gr_n=$((gr_n + 1))
        [ "$gr_n" -le "$max" ] || { printf 'GATEROOK_MORE:max\\n' >&2; exit 0; }
        gr_s=$(gr_stat "$1") || gr_s=-
        gr_t=; if [ -L "$1" ]; then gr_t=$(readlink -- "$1" 2>/dev/null) || gr_t=; fi
        printf 'E\\0%s\\0%s\\0%s\\0' "$gr_s" "$2" "$gr_t"
      }
      gr_d=$d; [ "$gr_d" = / ] && gr_d=
      for gr_f in "$gr_d"/* "$gr_d"/.[!.]* "$gr_d"/..?*; do
        { [ -e "$gr_f" ] || [ -L "$gr_f" ]; } || continue
        gr_b=${gr_f##*/}
        gr_entry "$gr_f" "$gr_b"
        if [ "$depth" = 2 ] && [ -d "$gr_f" ] && [ ! -L "$gr_f" ]; then
          if [ -r "$gr_f" ] && [ -x "$gr_f" ]; then
            for gr_g in "$gr_f"/* "$gr_f"/.[!.]* "$gr_f"/..?*; do
              { [ -e "$gr_g" ] || [ -L "$gr_g" ]; } || continue
              gr_entry "$gr_g" "$gr_b/${gr_g##*/}"
            done
          else
            printf 'U\\0%s\\0' "$gr_b"
          fi
        fi
      done
      """.replace("%SEEN%", Integer.toString(MAX_SEEN));

  static final String READ_SCRIPT = "LC_ALL=C; export LC_ALL\nf=$1; off=$2; len=$3\n" + LINKS + STAT + """
      gr_dir=${f%/*}; [ -n "$gr_dir" ] || gr_dir=/
      printf 'GATEROOK_ID:%s:%s\\n' "$(id -u)" "$(id -G)" >&2
      gr_links "$f"
      if [ -d "$gr_dir" ] && [ -w "$gr_dir" ] && [ -x "$gr_dir" ]; then printf 'GATEROOK_DIR:w\\n' >&2
      elif [ -d "$gr_dir" ]; then printf 'GATEROOK_DIR:r\\n' >&2; else exit 47; fi
      { [ -e "$f" ] || [ -L "$f" ]; } || exit 43
      [ -f "$f" ] || exit 44
      [ -r "$f" ] || exit 45
      exec 3<"$f"
      gr_a=$(gr_stat "$f") || exit 46
      gr_o=$(stat -Lc '%i' /dev/fd/3 2>/dev/null || stat -Lf '%i' /dev/fd/3 2>/dev/null) || exit 46
      gr_x=${gr_a#*:}; [ "${gr_x%%:*}" = "$gr_o" ] || exit 46
      gr_links "$f"
      printf 'GATEROOK_FILE:%s\\n' "$gr_a" >&2
      [ "$len" -gt 0 ] || exit 0
      tail -c +$((off + 1)) <&3 | head -c "$len"
      """;

  static final String WRITE_SCRIPT = "LC_ALL=C; export LC_ALL\nf=$1; want=$2; n=$3; new=$4\n" + LINKS + STAT + """
      gr_sha() {
        if command -v sha256sum >/dev/null 2>&1; then gr_h=$(sha256sum <"$1") || return 1
        elif command -v shasum >/dev/null 2>&1; then gr_h=$(shasum -a 256 <"$1") || return 1
        elif command -v sha256 >/dev/null 2>&1; then gr_h=$(sha256 -q <"$1") || return 1
        elif command -v openssl >/dev/null 2>&1; then gr_h=$(openssl dgst -sha256 -r <"$1") || return 1
        else return 2; fi
        printf '%s' "${gr_h%%[!0-9a-f]*}"
      }
      gr_dir=${f%/*}; [ -n "$gr_dir" ] || gr_dir=/
      gr_links "$f"
      [ -d "$gr_dir" ] || exit 47
      gr_u=$(umask); umask 077
      if [ "$want" = - ]; then
        { [ -e "$f" ] || [ -L "$f" ]; } && exit 48
      else
        [ -f "$f" ] || exit 49
        gr_h=$(gr_sha "$f"); [ $? -ne 2 ] || exit 50
        [ "$gr_h" = "$want" ] || exit 51
      fi
      gr_t=$(mktemp "$gr_dir/.gaterook-XXXXXXXXXX") || exit 52
      trap 'rm -f -- "$gr_t"' EXIT
      trap 'exit 1' HUP INT TERM PIPE
      head -c "$n" >"$gr_t" || exit 53
      gr_w=$(wc -c <"$gr_t") || exit 53
      [ "$((gr_w))" -eq "$n" ] || exit 53
      gr_h=$(gr_sha "$gr_t"); [ -z "$gr_h" ] || [ "$gr_h" = "$new" ] || exit 53
      if [ "$want" = - ]; then
        chmod "$(printf '%o' $((0666 & ~0$gr_u)))" "$gr_t" || exit 54
        { [ -e "$f" ] || [ -L "$f" ]; } && exit 48
        if ! ln -- "$gr_t" "$f" 2>/dev/null; then { [ -e "$f" ] || [ -L "$f" ]; } && exit 48; exit 56; fi
        rm -f -- "$gr_t"
      else
        gr_a=$(stat -c '%f:%u:%g' -- "$f" 2>/dev/null || stat -f '%Xp:%u:%g' -- "$f" 2>/dev/null) || exit 55
        gr_m=${gr_a%%:*}; gr_o=${gr_a#*:}
        chown "$gr_o" "$gr_t" 2>/dev/null || chgrp "${gr_o#*:}" "$gr_t" 2>/dev/null || :
        chmod "$(printf '%o' $((0x$gr_m & 07777)))" "$gr_t" || exit 54
        gr_links "$f"
        [ -f "$f" ] || exit 49
        gr_h=$(gr_sha "$f"); [ "$gr_h" = "$want" ] || exit 51
        mv -f -- "$gr_t" "$f" || exit 57
      fi
      trap - EXIT HUP INT TERM PIPE
      printf 'GATEROOK_WRITTEN:%s\\n' "$(gr_stat "$f")" >&2
      """;

  private RemoteFiles() {}

  // ── The lines that run ──────────────────────────────────────────────────────────────────────────────────────────

  /** {@code sh -c '<list script>' gaterook-ls '<path>' '<depth>' '<pattern>' '<max>'}. */
  static String listCommand(String path, int depth, String pattern, int max) {
    return line(LIST_SCRIPT, "gaterook-ls", path, Integer.toString(depth), pattern == null ? "" : pattern,
        Integer.toString(max));
  }

  /** {@code sh -c '<read script>' gaterook-read '<path>' '<offset>' '<length>'}. */
  static String readCommand(String path, long offset, long length) {
    return line(READ_SCRIPT, "gaterook-read", path, Long.toString(offset), Long.toString(length));
  }

  /**
   * {@code sh -c '<write script>' gaterook-write '<path>' '<SHA-256 now, or ->' '<bytes>' '<SHA-256 after>'}; the
   * content follows on stdin.
   */
  static String writeCommand(String path, String sha256Now, long bytes, String sha256After) {
    return line(WRITE_SCRIPT, "gaterook-write", path, sha256Now == null ? "-" : sha256Now, Long.toString(bytes),
        sha256After);
  }

  private static String line(String script, String name, String... args) {
    StringBuilder b = new StringBuilder("sh -c ").append(ShellQuote.quote(script)).append(' ').append(name);
    for (String a : args) {
      b.append(' ').append(ShellQuote.quote(a));
    }
    return b.toString();
  }

  // ── What the host said ──────────────────────────────────────────────────────────────────────────────────────────

  /**
   * One file as {@code stat} described it.
   *
   * @param mode     {@code st_mode}: the type and the permissions
   * @param mtime    seconds since the epoch, for the result
   * @param identity what changes with every write, chmod, chown or replacement: device, inode, size, both times with
   *                 their fractions where the host's stat gives them
   */
  record Stat(long size, int mode, int links, long uid, long gid, long mtime, String owner, String group,
      String identity) {

    String type() {
      return type(mode);
    }

    static String type(int mode) {
      return switch (mode & 0170000) {
        case 0100000 -> "file";
        case 0040000 -> "directory";
        case 0120000 -> "symlink";
        case 0010000 -> "fifo";
        case 0140000 -> "socket";
        case 0020000 -> "char-device";
        case 0060000 -> "block-device";
        default -> "unknown";
      };
    }

    /** {@code -rw-r--r--}, {@code drwxr-sr-x}, {@code -rwsr-xr-x}: as {@code ls -l} shows it. */
    String permissions() {
      return permissions(mode);
    }

    static String permissions(int mode) {
      char kind = switch (mode & 0170000) {
        case 0040000 -> 'd';
        case 0120000 -> 'l';
        case 0010000 -> 'p';
        case 0140000 -> 's';
        case 0020000 -> 'c';
        case 0060000 -> 'b';
        default -> '-';
      };
      StringBuilder p = new StringBuilder().append(kind);
      String rwx = "rwxrwxrwx";
      for (int i = 0; i < 9; i++) {
        p.append((mode & (0400 >> i)) != 0 ? rwx.charAt(i) : '-');
      }
      special(p, 3, (mode & 04000) != 0, 's');
      special(p, 6, (mode & 02000) != 0, 's');
      special(p, 9, (mode & 01000) != 0, 't');
      return p.toString();
    }

    private static void special(StringBuilder p, int at, boolean set, char mark) {
      if (set) {
        p.setCharAt(at, p.charAt(at) == '-' ? Character.toUpperCase(mark) : mark);
      }
    }

    /** {@code 0644}, {@code 4755}. */
    String octal() {
      return String.format(Locale.ROOT, "%04o", mode & 07777);
    }

    String modified() {
      return Instant.ofEpochSecond(mtime).toString();
    }
  }

  /** An entry of a listing; {@code stat} is {@code null} when the entry went away before it was described. */
  record Entry(String path, String target, Stat stat) {}

  /** What the list script printed: its entries, the folders it couldn't open, and why it stopped early. */
  record Listing(List<Entry> entries, List<String> unreadable, String stoppedAt, boolean cut) {}

  /**
   * Parses the list script's records: {@code E\0<stat>\0<relative path>\0<link target>\0} and {@code U\0<path>\0}.
   * A record cut by the output limit is dropped.
   */
  static Listing parseListing(byte[] stdout, byte[] stderr, boolean cut) {
    List<Entry> entries = new ArrayList<>();
    List<String> unreadable = new ArrayList<>();
    List<String> fields = new ArrayList<>();
    int start = 0;
    for (int i = 0; i < stdout.length; i++) {
      if (stdout[i] != 0) {
        continue;
      }
      fields.add(new String(stdout, start, i - start, StandardCharsets.UTF_8));
      start = i + 1;
      if (fields.getFirst().equals("E") && fields.size() == 4) {
        entries.add(new Entry(fields.get(2), fields.get(3).isEmpty() ? null : fields.get(3), listStat(fields.get(1))));
        fields.clear();
      } else if (fields.getFirst().equals("U") && fields.size() == 2) {
        unreadable.add(fields.get(1));
        fields.clear();
      } else if (!fields.getFirst().equals("E") && !fields.getFirst().equals("U")) {
        fields.clear(); // not a record: skipped
      }
    }
    String stopped = null;
    for (String line : new String(stderr, StandardCharsets.UTF_8).split("\n")) {
      if (line.startsWith(MORE)) {
        stopped = line.substring(MORE.length()).strip();
      }
    }
    return new Listing(List.copyOf(entries), List.copyOf(unreadable), stopped, cut);
  }

  /** {@code <mode hex>:<size>:<mtime>:<uid>:<gid>:<links>|<owner>|<group>}; {@code null} for {@code -} or garbage. */
  static Stat listStat(String s) {
    String[] parts = s.split("\\|", 3);
    String[] n = parts[0].split(":");
    if (parts.length < 3 || n.length != 6) {
      return null;
    }
    try {
      int mode = Integer.parseInt(n[0], 16);
      return new Stat(Long.parseLong(n[1]), mode, Integer.parseInt(n[5]), Long.parseLong(n[3]),
          Long.parseLong(n[4]), Long.parseLong(n[2]), name(parts[1], n[3]), name(parts[2], n[4]), null);
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /**
   * {@code <dev>:<ino>:<size>:<mode hex>:<links>:<uid>:<gid>:<mtime>|<mtime>|<ctime>|<owner>|<group>} of the read and
   * write scripts; {@code null} when it isn't one.
   */
  static Stat fileStat(String s) {
    String[] parts = s.split("\\|", 5);
    if (parts.length < 5) {
      return null;
    }
    String[] n = parts[0].split(":");
    if (n.length != 8) {
      return null;
    }
    try {
      int mode = Integer.parseInt(n[3], 16);
      String identity = n[0] + ":" + n[1] + ":" + n[2] + ":" + n[3] + ":" + n[5] + ":" + n[6] + "|" + parts[1]
          + "|" + parts[2];
      return new Stat(Long.parseLong(n[2]), mode, Integer.parseInt(n[4]), Long.parseLong(n[5]), Long.parseLong(n[6]),
          Long.parseLong(n[7]), name(parts[3], n[5]), name(parts[4], n[6]), identity);
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** A user or group name as the host gave it; its number when it has none ({@code UNKNOWN} of GNU stat). */
  private static String name(String given, String number) {
    String s = given.strip();
    return s.isEmpty() || s.equals("UNKNOWN") ? number : OutputSanitizer.sanitize(s);
  }

  /** What the read script said about the file, its folder and the account. */
  record Read(byte[] data, Stat stat, boolean folderWritable, long uid, List<Long> groups) {}

  /**
   * The read script's answer: stdout is the file's bytes, stderr its {@link #ID}, {@link #DIR} and {@link #FILE} lines.
   *
   * @throws ConnectorException for an exit status the script gives a meaning, with its message
   */
  static Read parseRead(String path, SshExec.Result r, String user) throws ConnectorException {
    String err = new String(r.stderr(), StandardCharsets.UTF_8);
    Integer exit = r.exitStatus();
    if (exit == null || exit != 0) {
      throw failure(path, exit, r.stdout(), err, user, false);
    }
    Stat stat = null;
    boolean writable = false;
    long uid = -1;
    List<Long> groups = new ArrayList<>();
    for (String line : err.split("\n")) {
      if (line.startsWith(FILE)) {
        stat = fileStat(line.substring(FILE.length()));
      } else if (line.startsWith(DIR)) {
        writable = line.substring(DIR.length()).strip().equals("w");
      } else if (line.startsWith(ID)) {
        String[] id = line.substring(ID.length()).split(":", 2);
        try {
          uid = Long.parseLong(id[0].strip());
          if (id.length > 1) {
            for (String g : id[1].strip().split("\\s+")) {
              if (!g.isEmpty()) {
                groups.add(Long.parseLong(g));
              }
            }
          }
        } catch (NumberFormatException ignored) {
          // An id that isn't a number: the owner checks of a write then say nothing.
        }
      }
    }
    if (stat == null) {
      throw ConnectorException.resourceError("The host's answer about " + path + " isn't one GateRook reads: the "
          + "account needs a POSIX shell and stat, readlink, id, tail and head.", null);
    }
    return new Read(r.stdout(), stat, writable, uid, List.copyOf(groups));
  }

  /** The written file's {@code stat}, from the write script's last line; {@code null} when it didn't say. */
  static Stat written(byte[] stderr) {
    for (String line : new String(stderr, StandardCharsets.UTF_8).split("\n")) {
      if (line.startsWith(WRITTEN)) {
        return fileStat(line.substring(WRITTEN.length()));
      }
    }
    return null;
  }

  /**
   * What an exit status of the scripts means, in words for the agent.
   *
   * @param write the write script: a refusal there says that nothing was written
   */
  static ConnectorException failure(String path, Integer exit, byte[] stdout, String stderr, String user,
      boolean write) {
    String notWritten = write ? " Not written." : "";
    if (exit == null) {
      return ConnectorException.resourceError("The command for " + path + " ended without an exit status.", null);
    }
    return switch (exit) {
      case 41 -> {
        String link = "";
        for (String line : stderr.split("\n")) {
          if (line.startsWith(LINK)) {
            link = line.substring(LINK.length()).strip();
          }
        }
        String target = OutputSanitizer.sanitize(trimNewline(new String(stdout, StandardCharsets.UTF_8)));
        String resolved = resolve(link, target, path);
        yield ConnectorException.badInput((link.isEmpty() ? "A segment of " + path : link) + " is a symbolic link"
            + (target.isEmpty() ? "" : " to " + target) + ". The file tools follow no links"
            + (resolved == null ? "" : ": use " + resolved + ", the path it leads to") + "." + notWritten);
      }
      case 43 -> ConnectorException.badInput(path + " doesn't exist.");
      case 44 -> ConnectorException.badInput(path + (write ? " isn't a regular file." : " isn't a regular file: "
          + "ssh_read_file reads files, ssh_list_dir lists folders."));
      case 45 -> ConnectorException.resourceError(user + " may not read " + path + ".", null);
      case 46 -> ConnectorException.resourceError(path + " changed while GateRook opened it. Try again.", null);
      case 47 -> ConnectorException.badInput("The folder of " + path + " doesn't exist." + notWritten);
      case 48 -> ConnectorException.denied(path + " exists now: it was created after the approval, and mode "
          + "create never replaces a file." + notWritten);
      case 49 -> ConnectorException.denied(path + " is no longer the regular file that was approved." + notWritten);
      case 50 -> ConnectorException.resourceError("The host has none of sha256sum, shasum, sha256 or openssl, which "
          + "GateRook needs to check that " + path + " is still the file that was approved." + notWritten, null);
      case 51 -> ConnectorException.denied(path + " changed after the approval: its SHA-256 is no longer the one the "
          + "approved diff was made from." + notWritten + " Read it again and ask for a new approval.");
      case 52 -> ConnectorException.resourceError(user + " can't create a temporary file in "
          + RemotePaths.parent(path) + ", which GateRook writes first and renames into place." + notWritten, null);
      case 53 -> ConnectorException.resourceError("The new content of " + path + " didn't arrive whole on the host "
          + "(a full disk?); the temporary file was removed." + notWritten, null);
      case 54 -> ConnectorException.resourceError("GateRook couldn't set the permissions of the new " + path + "."
          + notWritten, null);
      case 55 -> ConnectorException.resourceError("GateRook couldn't read the mode and owner of " + path + "."
          + notWritten, null);
      case 56 -> ConnectorException.resourceError("The file system of " + RemotePaths.parent(path) + " refused the "
          + "hard link that creates " + path + " only if no file has its name." + notWritten, null);
      case 57 -> ConnectorException.resourceError("The rename that replaces " + path + " failed." + notWritten, null);
      default -> ConnectorException.resourceError("The command for " + path + " failed (exit status " + exit + "). "
          + "The account needs a POSIX shell and the stat, readlink, head, tail, wc and id commands" + (write
              ? ", mktemp, ln, mv and chmod" : "") + "." + notWritten, null);
    };
  }

  /**
   * The path a refused link leads to, normalized as text, with what followed the link in the call's path; {@code null}
   * when it can't be named (an empty or odd target).
   */
  static String resolve(String link, String target, String path) {
    if (link.isEmpty() || target.isEmpty() || !path.startsWith(link)) {
      return null;
    }
    String base = target.startsWith("/") ? target : RemotePaths.parent(link) + "/" + target;
    String rest = path.substring(link.length());
    try {
      return RemotePaths.normalize(base + rest, "path");
    } catch (ToolRefusal e) {
      return null;
    }
  }

  private static String trimNewline(String s) {
    return s.endsWith("\n") ? s.substring(0, s.length() - 1) : s;
  }

  /** Bytes for a message: {@code 1,234 bytes}. */
  static String bytes(long n) {
    return String.format(Locale.US, "%,d byte%s", n, n == 1 ? "" : "s");
  }
}
