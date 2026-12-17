package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Which login shells get a line with a quoted value ({@link LoginShell}): the ones that read single quotes the POSIX
 * way, by name. Everything else, and no answer, gets none.
 */
class LoginShellTest {

  @ParameterizedTest
  @ValueSource(strings = {"sh", "bash", "rbash", "dash", "zsh", "ksh", "ksh93", "mksh", "pdksh", "oksh", "loksh",
      "ash", "yash", "posh", "busybox", "bash5", "bash-5.2", "zsh-5.9", "ksh2020"})
  void posixShellsReadAQuotedValueAsOneWord(String name) {
    assertThat(LoginShell.posix(name)).isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "fish", "csh", "tcsh", "nu", "xonsh", "elvish", "pwsh", "powershell.exe", "cmd.exe",
      "git-shell", "nologin", "false", "rc", "es", "$SHELL", "bash x", "bash;id", "shx", "xsh", "fish-3.7"})
  void otherShellsAndNoAnswerAreNotPosix(String name) {
    assertThat(LoginShell.posix(name)).isFalse();
  }

  @Test
  void aMissingNameIsNotPosix() {
    assertThat(LoginShell.posix(null)).isFalse();
  }

  @Test
  void theNameIsTheLastPartOfTheAnswersPath() {
    assertThat(LoginShell.name("gaterook-shell=/bin/bash\n")).isEqualTo("bash");
    assertThat(LoginShell.name("gaterook-shell=/usr/local/bin/fish\r\n")).isEqualTo("fish");
    assertThat(LoginShell.name("gaterook-shell=zsh\n")).isEqualTo("zsh");
  }

  @Test
  void whatAProfilePrintsAroundTheAnswerIsNotTheAnswer() {
    assertThat(LoginShell.name("Welcome to dev-vm\ngaterook-shell=/bin/dash\nbye\n")).isEqualTo("dash");
  }

  @Test
  void noAnswerLineIsNoName() {
    assertThat(LoginShell.name("")).isEmpty();
    assertThat(LoginShell.name("command not found\n")).isEmpty();
    // A shell that doesn't know the variable prints the mark alone, or the question as it stands.
    assertThat(LoginShell.name("gaterook-shell=\n")).isEmpty();
    assertThat(LoginShell.posix(LoginShell.name("gaterook-shell=$SHELL\n"))).isFalse();
  }

  @Test
  void theRefusalNamesAPlainShellAndKeepsOtherHostTextOut() {
    assertThat(LoginShell.problem("fish", "Runbook compose-logs", "deploy"))
        .startsWith("The login shell of deploy is fish, not a POSIX shell. Runbook compose-logs carries a value")
        .contains("Not executed");
    assertThat(LoginShell.problem("", "A log command", "deploy"))
        .startsWith("The login shell of deploy didn't say what it is.");
    assertThat(LoginShell.problem("x‮y; rm", "A log command", "deploy"))
        .doesNotContain("‮").doesNotContain("rm").contains("one GateRook doesn't know");
  }
}
