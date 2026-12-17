package com.gaterook.connectors.ssh;

/**
 * Why the arguments of a file or Docker tool are refused, found without I/O: the rule's id below the policy's prefix
 * ({@code path-invalid}, {@code credential-file}, …), the agent's message and a hint. {@code classify} turns it into a
 * DENY ({@code dev.ssh.credential-file}); {@code prepare} and {@code execute} into their own refusals.
 */
final class ToolRefusal extends Exception {
  private static final long serialVersionUID = 1L;

  final String rule;
  final String hint;

  ToolRefusal(String rule, String message, String hint) {
    super(message, null, false, false);
    this.rule = rule;
    this.hint = hint;
  }
}
