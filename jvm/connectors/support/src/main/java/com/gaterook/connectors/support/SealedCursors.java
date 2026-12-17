package com.gaterook.connectors.support;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A connector's cursors: its prefix ({@code bq1.}) and a handle the core seals ({@code ExecContext.handles()}), so an
 * agent can neither forge one nor move it to another connection or request. Inside are the connection, a hash of the
 * request without its page, and the position where the connector goes on. A handle's purpose is
 * {@code <name>.<kind>} with dashes ({@code bigquery.bigquery-query}): the core's sealed handles take lower-case
 * letters, digits, dots and dashes only, at most 48 characters. The kind is the tool unless a connector names its
 * kinds itself.
 */
public final class SealedCursors {

  private final String prefix;
  private final String name;
  private final Duration ttl;
  private final String age;

  public SealedCursors(String prefix, String name, Duration ttl) {
    this.prefix = prefix;
    this.name = name;
    this.ttl = ttl;
    this.age = ttl.toHours() == 1 ? "an hour" : ttl.toHours() + " hours";
  }

  /** The sealed handle's purpose of a kind of cursor. */
  public String purpose(String kind) {
    return name + "." + kind.replace('_', '-');
  }

  public String seal(ExecContext ctx, String kind, String connectionId, String hash, JsonNode position) {
    ObjectNode n = JsonNodeFactory.instance.objectNode();
    n.put("c", connectionId);
    n.put("h", hash);
    n.set("p", position);
    return prefix + ctx.handles().seal(purpose(kind), n, ttl);
  }

  /** Where the page of {@code cursor} of {@code tool} starts, checked against the connection and the request. */
  public JsonNode open(ExecContext ctx, String tool, String cursor, String connectionId, String hash)
      throws ConnectorException {
    return open(ctx, tool, tool, cursor, connectionId, hash);
  }

  /** As {@link #open(ExecContext, String, String, String, String)}, for a kind that isn't the tool's name. */
  public JsonNode open(ExecContext ctx, String kind, String tool, String cursor, String connectionId, String hash)
      throws ConnectorException {
    if (!cursor.startsWith(prefix)) {
      throw ConnectorException.badInput("This cursor doesn't come from " + tool + ". Pass nextCursor of the "
          + "previous answer, or leave cursor out.");
    }
    Optional<JsonNode> body = ctx.handles().open(purpose(kind), cursor.substring(prefix.length()));
    if (body.isEmpty()) {
      throw ConnectorException.badInput("The cursor is invalid or older than " + age + ". Start again without "
          + "cursor.");
    }
    JsonNode n = body.get();
    if (!connectionId.equals(n.path("c").asString(null)) || !hash.equals(n.path("h").asString(null))) {
      throw ConnectorException.badInput("This cursor belongs to another connection or request. Send the request "
          + "unchanged with its cursor, or leave cursor out.");
    }
    return n.path("p");
  }

  /** A short hash of what a request asks, its page left out. */
  public static String hash(JsonNode request) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(request.toString()
          .getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest, 0, 12);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
