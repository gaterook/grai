package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connectors.support.OutputSanitizer;
import java.time.Duration;
import java.util.regex.Pattern;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.AttributeRepository;

/**
 * The login shell of the account a session signed in as. The SSH server hands every command line to it
 * ({@code <login shell> -c <line>}), and GateRook quotes the values an agent chooses the POSIX way
 * ({@link ShellQuote}): one word for sh, bash, dash, zsh and ksh. A shell that reads single quotes another way would
 * read such a value as more than a word: fish takes a backslash inside them as an escape, {@code cmd.exe} and a network
 * device's command line don't know them at all. So a line that carries a quoted value an agent chose (a runbook's text
 * parameter, a log search) runs only where the login shell is a POSIX shell.
 *
 * <p>The shell says its own name, once per session: {@link #QUESTION} holds nothing but a word and a variable, which
 * sh, bash, zsh, ksh, fish, csh and tcsh all read the same way, and the SSH server sets {@code SHELL} to the account's
 * login shell before it starts it. The account is the person's own and isn't what this guards against: the values
 * are. Whatever isn't a known POSIX shell refuses the line, and so does no answer at all (a forced command, a shell
 * that doesn't know {@code $SHELL}).
 */
final class LoginShell {

  /** What the login shell is asked. */
  static final String QUESTION = "echo gaterook-shell=$SHELL";

  private static final String MARK = "gaterook-shell=";

  /** The longest the question may take, within the call's time. */
  private static final Duration WAIT = Duration.ofSeconds(5);

  /**
   * The shells that read {@code '…'} as POSIX does, by the name at the end of their path, with a version after it
   * ({@code bash5}, {@code zsh-5.9}, {@code ksh93}).
   */
  private static final Pattern POSIX = Pattern.compile(
      "(?:sh|r?bash|dash|zsh|m?ksh|pdksh|l?oksh|ash|yash|posh|busybox)(?:[-_.]?[0-9][0-9._-]{0,15})?");

  /** The answer of a session, kept with it: a pooled session is asked once. */
  private static final AttributeRepository.AttributeKey<String> NAME = new AttributeRepository.AttributeKey<>();

  private LoginShell() {}

  /**
   * The name of the session's login shell ({@code bash} for {@code /usr/local/bin/bash}); empty when the host didn't
   * say. An answer is kept for the session; a question that got none (the deadline, a broken channel) is asked again
   * by the next call.
   *
   * @param budget the time the call has left for it
   */
  static String of(ClientSession session, Duration budget, ExecContext ctx)
      throws ConnectorException, SshExec.ChannelRefused {
    String known = session.getAttribute(NAME);
    if (known != null) {
      return known;
    }
    Duration wait = budget.compareTo(WAIT) < 0 ? budget : WAIT;
    if (wait.isNegative() || wait.isZero()) {
      throw ConnectorException.timeout("No time left to ask the host for its login shell. Raise Tool timeout in "
          + "Limits.");
    }
    SshExec.Result r = SshExec.run(session, QUESTION, wait, 4096, 4096, ctx);
    if (r.timedOut() || r.cancelled()) {
      throw ConnectorException.timeout("The host didn't say what its login shell is in time.");
    }
    if (r.exitStatus() == null) {
      return "";
    }
    String name = name(OutputSanitizer.decode(r.stdout()));
    session.setAttribute(NAME, name);
    return name;
  }

  /** The shell's name in what the question printed; empty without the answer's line. */
  static String name(String stdout) {
    for (String line : stdout.split("\n")) {
      String text = line.strip();
      if (text.startsWith(MARK)) {
        String path = text.substring(MARK.length()).strip();
        return path.substring(path.lastIndexOf('/') + 1);
      }
    }
    return "";
  }

  /** Whether a shell of this name reads single quotes the POSIX way. */
  static boolean posix(String name) {
    return name != null && POSIX.matcher(name).matches();
  }

  /**
   * Refuses a line with a quoted value unless the session's login shell is a POSIX shell.
   *
   * @param what what was to run, for the message: {@code Runbook compose-logs}, {@code The log search}
   */
  static void require(ClientSession session, Duration budget, ExecContext ctx, String what, String account)
      throws ConnectorException, SshExec.ChannelRefused {
    String name = of(session, budget, ctx);
    if (!posix(name)) {
      throw ConnectorException.denied(problem(name, what, account));
    }
  }

  /** Why a line with a quoted value doesn't run under this shell, and what the person can do. */
  static String problem(String name, String what, String account) {
    String shell = name == null || name.isEmpty() ? "The login shell of " + account + " didn't say what it is"
        : "The login shell of " + account + " is " + shown(name) + ", not a POSIX shell";
    return shell + ". " + what + " carries a value that GateRook quotes for sh, bash, dash, zsh or ksh, and "
        + "another shell could read it as more than a word. Not executed. Give the account one of these as its "
        + "login shell.";
  }

  /** The name as the host gave it when it is a plain word: the host's text otherwise stays out of the message. */
  static String shown(String name) {
    return name.matches("[A-Za-z0-9._+-]{1,32}") ? name : "one GateRook doesn't know";
  }
}
