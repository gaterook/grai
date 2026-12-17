package com.gaterook.connectors.cosmosdb;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connectors.support.SealedCursors;
import java.time.Duration;
import java.util.regex.Pattern;
import tools.jackson.databind.node.JsonNodeFactory;

/**
 * Cursors of the Cosmos DB reads ({@link SealedCursors}): inside is Cosmos DB's continuation token
 * ({@code x-ms-continuation}), which is opaque and only ever goes back to the request it came from.
 */
final class Cursors {

  static final SealedCursors SEALED = new SealedCursors("cdb1.", "cosmosdb", Duration.ofHours(24));
  /** The longest cursor the tools' input schemas take. */
  static final int MAX_LENGTH = 16_384;
  /** A continuation token goes back into a header: printable ASCII only. */
  private static final Pattern TOKEN = Pattern.compile("[\\x20-\\x7E]{1,12000}");

  private Cursors() {}

  /** The sealed cursor, or {@code null} when the token can't go into one (too long, or not ASCII). */
  static String seal(ExecContext ctx, String tool, String connectionId, String hash, String continuation) {
    if (!TOKEN.matcher(continuation).matches()) {
      return null;
    }
    String sealed = SEALED.seal(ctx, tool, connectionId, hash, JsonNodeFactory.instance.stringNode(continuation));
    return sealed.length() > MAX_LENGTH ? null : sealed;
  }

  /** The continuation token of {@code cursor}, checked against the connection and the request. */
  static String open(ExecContext ctx, String tool, String cursor, String connectionId, String hash)
      throws ConnectorException {
    String token = SEALED.open(ctx, tool, cursor, connectionId, hash).asString("");
    if (!TOKEN.matcher(token).matches()) {
      throw ConnectorException.badInput("The cursor is invalid. Start again without cursor.");
    }
    return token;
  }
}
