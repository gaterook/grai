package com.gaterook.connectors.firebase;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;

/**
 * A Firebase emulator from the jar firebase-tools caches, started on a free loopback port for one test class and
 * stopped after it (FirestoreEmulatorIT, RtdbEmulatorIT). An environment variable names the jar, else firebase-tools'
 * cache; without the jar the test class is skipped, saying where it looked. Nothing is downloaded and no firebase CLI
 * runs: the jar runs on this JVM's own Java. Its output goes to a log under {@code target/}, shown if it doesn't start.
 */
final class EmulatorProcess implements AutoCloseable {

  /** Where firebase-tools keeps the emulators it downloaded. */
  static final Path CACHE = Path.of(System.getProperty("user.home"), ".cache", "firebase", "emulators");
  static final Duration START = Duration.ofSeconds(90);

  private final String name;
  private final Process process;
  private final Path log;
  final int port;

  private EmulatorProcess(String name, Process process, Path log, int port) {
    this.name = name;
    this.process = process;
    this.log = log;
    this.port = port;
  }

  /** The jar {@code variable} names, else {@code file} in firebase-tools' cache. */
  static Path jar(String variable, String file) {
    String given = System.getenv(variable);
    return given != null && !given.isBlank() ? Path.of(given.strip()) : CACHE.resolve(file);
  }

  /**
   * Starts the emulator {@code name} from the jar {@code variable} names, else {@code file} in firebase-tools' cache,
   * on a free loopback port, and waits until {@code ready} (a path) answers it. Without the jar it starts nothing, says
   * so on the standard error, and {@link #skipIfMissing} skips each test with the same words.
   *
   * @param options the JVM options before {@code -jar}
   * @param args    the emulator's arguments, {@code %d} standing for the port
   * @return {@code null} without the jar
   */
  static EmulatorProcess start(String name, String variable, String file, List<String> options, List<String> args,
      String ready) throws IOException, InterruptedException {
    Path jar = jar(variable, file);
    String missing = missing(name, variable, jar);
    if (missing != null) {
      System.err.println(missing);
      return null;
    }
    int port = freePort();
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    command.addAll(options);
    command.add("-jar");
    command.add(jar.toString());
    args.forEach(a -> command.add(a.replace("%d", String.valueOf(port))));
    Path dir = Files.createDirectories(Path.of("target", "emulators").toAbsolutePath());
    Path log = dir.resolve(name.toLowerCase(Locale.ROOT).replace(' ', '-') + "-" + port + ".log");
    Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile())
        .directory(dir.toFile()).start();
    EmulatorProcess emulator = new EmulatorProcess(name, process, log, port);
    try {
      emulator.await(ready);
    } catch (IOException | InterruptedException | RuntimeException e) {
      emulator.close();
      throw e;
    }
    return emulator;
  }

  /** Why the tests against {@code name} can't run on this computer, or {@code null} when its jar is there. */
  static String missing(String name, String variable, Path jar) {
    return Files.isRegularFile(jar) ? null : name + " not found at " + jar + ": set " + variable + " to its jar, or "
        + "let firebase-tools download it into " + CACHE + ". The tests against the real emulator are skipped.";
  }

  /** Skips the test when {@code emulator} didn't start for want of its jar ({@link #start} returned {@code null}). */
  static void skipIfMissing(EmulatorProcess emulator, String name, String variable, String file) {
    Assumptions.assumeTrue(emulator != null, () -> missing(name, variable, jar(variable, file)));
  }

  /** {@code http://127.0.0.1:<port>}, as a person enters it. */
  String url() {
    return "http://127.0.0.1:" + port;
  }

  /** Waits until {@code path} answers anything over HTTP, or fails with the end of the emulator's output. */
  private void await(String path) throws IOException, InterruptedException {
    Instant until = Instant.now().plus(START);
    try (HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build()) {
      while (Instant.now().isBefore(until)) {
        if (!process.isAlive()) {
          throw new IllegalStateException(name + " stopped with " + process.exitValue() + " before it answered:\n"
              + tail());
        }
        try {
          HttpResponse<Void> r = http.send(HttpRequest.newBuilder(URI.create(url() + path))
              .timeout(Duration.ofSeconds(2)).build(), HttpResponse.BodyHandlers.discarding());
          if (r.statusCode() < 500) {
            return;
          }
        } catch (IOException e) {
          // Not listening yet.
        }
        Thread.sleep(250);
      }
    }
    throw new IllegalStateException(name + " didn't answer on " + url() + " within " + START.toSeconds() + " s:\n"
        + tail());
  }

  private String tail() {
    try {
      List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
      return String.join("\n", lines.subList(Math.max(0, lines.size() - 40), lines.size()));
    } catch (IOException e) {
      return "(no output: " + e.getMessage() + ")";
    }
  }

  private static int freePort() throws IOException {
    try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      return s.getLocalPort();
    }
  }

  /** Stops the emulator, forcibly when it doesn't stop within ten seconds. */
  @Override
  public void close() throws InterruptedException {
    process.destroy();
    if (!process.waitFor(10, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      process.waitFor(10, TimeUnit.SECONDS);
    }
  }
}
