package com.gaterook.connectors.duckdb;

import com.gaterook.connector.api.ConnectorException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Recheck the core's file policy when a worker opens a saved connection or lists local suggestions. */
final class DuckDbAccess {

  private static final Set<String> CREDENTIAL_FILES = Set.of("cookies", "login data", "login data for account",
      "web data", "key3.db", "key4.db", "cert9.db", "cookies.sqlite", "logins.json", "credentials.db",
      "access_tokens.db");

  // The core supplies the same list used for localpath.CheckFile, CheckFolder and the macOS sandbox.
  private static final List<Path> ROOTS = roots(System.getenv("GRAI_WORKER_PROTECTED_PATHS"));

  private DuckDbAccess() {}

  static List<Path> roots(String value) {
    if (value == null) {
      // Standalone connector hosts have no GRAI environment. The module still checks its own home.
      return List.of();
    }
    try {
      List<Path> paths = new ArrayList<>();
      for (String name : Manifests.JSON.readValue(value, String[].class)) {
        Path path = Path.of(name);
        if (!path.isAbsolute()) {
          return null;
        }
        paths.add(path.normalize());
      }
      return paths.isEmpty() ? null : List.copyOf(paths);
    } catch (RuntimeException e) {
      return null;
    }
  }

  static boolean blocked(Path real, boolean recursive) {
    return blocked(real, recursive, ROOTS);
  }

  static boolean blocked(Path real, boolean recursive, List<Path> roots) {
    if (roots == null) {
      return true;
    }
    for (Path root : roots) {
      if (overlap(real, root, recursive)) {
        return true;
      }
      try {
        if (overlap(real, root.toRealPath(), recursive)) {
          return true;
        }
      } catch (IOException | SecurityException ignored) {
        // Roots also name folders that do not exist or are deliberately hidden by the OS sandbox.
      }
    }
    return false;
  }

  private static boolean overlap(Path real, Path root, boolean recursive) {
    return real.startsWith(root) || recursive && root.startsWith(real);
  }

  static boolean allowedFileName(Path file) {
    return !CREDENTIAL_FILES.contains(file.getFileName().toString().toLowerCase(Locale.ROOT));
  }

  /** The Go core also checks the file identity and link count on Windows before dispatch. */
  static boolean regular(Path file, BasicFileAttributes attrs) throws IOException {
    if (!attrs.isRegularFile() || attrs.isSymbolicLink() || attrs.isOther() || !allowedFileName(file)) {
      return false;
    }
    return DuckDbFiles.WINDOWS
        || ((Number) Files.getAttribute(file, "unix:nlink", LinkOption.NOFOLLOW_LINKS)).longValue() == 1;
  }

  /**
   * The SQL classifier checks the text without I/O. At execution, resolve every input against the selected
   * folder. Let the locked instance expand patterns so these checks and the file reader use the same glob syntax.
   */
  static void checkReads(List<DuckSql.FileRef> files, List<DuckDbFiles.Folder> folders, Connection connection,
      DuckDbEngine.Call call) throws SQLException, ConnectorException {
    for (DuckSql.FileRef file : files) {
      if (!file.glob()) {
        checkInput(file.path(), folders);
        continue;
      }
      try (PreparedStatement statement = connection.prepareStatement("SELECT file FROM system.main.glob(?)")) {
        call.running(statement);
        statement.setString(1, file.path());
        try (ResultSet matches = statement.executeQuery()) {
          while (matches.next()) {
            if (call.stopped()) {
              throw new SQLException("Stopped while checking data files.");
            }
            checkInput(matches.getString(1), folders);
          }
        }
      }
    }
  }

  private static void checkInput(String name, List<DuckDbFiles.Folder> folders) throws ConnectorException {
    try {
      Path path = Path.of(name);
      Path real = path.toRealPath();
      if (allowedFileName(path) && regular(real,
          Files.readAttributes(real, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS))) {
        for (DuckDbFiles.Folder folder : folders) {
          if ((path.startsWith(folder.configured()) || path.startsWith(folder.real())) && real.startsWith(folder.real())) {
            return;
          }
        }
      }
    } catch (IOException | IllegalArgumentException | SecurityException | UnsupportedOperationException e) {
      throw denied();
    }
    throw denied();
  }

  static ConnectorException denied() {
    return ConnectorException.denied("Use ordinary local files outside protected folders. Remove file aliases "
        + "and keep the database separate from its data folders.");
  }
}
