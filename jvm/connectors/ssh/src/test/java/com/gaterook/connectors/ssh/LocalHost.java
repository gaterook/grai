package com.gaterook.connectors.ssh;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

/**
 * The file tools' host played by this computer: each command line runs with {@code /bin/sh -c}, as sshd hands it to a
 * POSIX login shell, with its stdin, and comes back as {@link SshExec} would report it. It records the lines, so a
 * test can show what reached the host and that a refusal sent nothing.
 */
final class LocalHost implements FileTools.Host {

  final List<String> commands = new CopyOnWriteArrayList<>();
  /** What the next run reports instead of running: a connection that broke while the command ran. */
  volatile boolean breakNext;

  @Override
  public SshExec.Result run(String wire, byte[] stdin, long maxOut, long maxErr) {
    commands.add(wire);
    if (breakNext) {
      breakNext = false;
      return new SshExec.Result(null, null, new byte[0], new byte[0], 0, 0, null, false, false, 1);
    }
    try {
      Process p = new ProcessBuilder("/bin/sh", "-c", wire).start();
      Thread in = Thread.ofVirtual().start(() -> {
        try (OutputStream o = p.getOutputStream()) {
          if (stdin != null) {
            o.write(stdin);
          }
        } catch (IOException ignored) {
          // The command stopped reading.
        }
      });
      byte[][] err = new byte[1][];
      Thread e = Thread.ofVirtual().start(() -> err[0] = read(p.getErrorStream(), maxErr));
      byte[] out = read(p.getInputStream(), maxOut);
      boolean cut = out.length > maxOut;
      if (cut) {
        out = Arrays.copyOf(out, (int) maxOut);
        p.destroy();
      }
      if (!p.waitFor(20, TimeUnit.SECONDS)) {
        p.destroyForcibly();
        throw new IllegalStateException("The command didn't end: " + wire);
      }
      in.join();
      e.join();
      return new SshExec.Result(cut ? null : p.exitValue(), null, out, err[0], out.length, err[0].length,
          cut ? "output_limit" : null, false, false, 1);
    } catch (IOException ex) {
      throw new IllegalStateException(ex);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(ex);
    }
  }

  /** Up to one byte past {@code max}, so that a cut shows. */
  private static byte[] read(InputStream in, long max) {
    try {
      byte[] all = in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, max + 1));
      in.transferTo(OutputStream.nullOutputStream());
      return all;
    } catch (IOException e) {
      return new byte[0];
    }
  }

  @Override
  public String where() {
    return "deploy@127.0.0.1:22";
  }

  @Override
  public String user() {
    return "deploy";
  }
}
