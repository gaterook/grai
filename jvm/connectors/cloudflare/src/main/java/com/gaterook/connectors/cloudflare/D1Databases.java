package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ConnectorException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * D1 databases as agents name them: by uuid, or by name, which is unique in an account and looked up in the account's
 * list of databases. Nothing is kept between calls: an approved statement resolves its database again, and its
 * request then names the uuid that the approval showed, or it doesn't match and is refused.
 */
final class D1Databases {

  /** A database's name, as Cloudflare's schema writes it. */
  static final Pattern NAME = Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9_-]{0,254}");
  /** Databases per page of a lookup by name, and pages read at most. */
  static final int PER_PAGE = 1_000;
  static final int PAGES = 3;
  /** What a database's details hold that agents see. */
  static final String[] FIELDS = {"uuid", "name", "created_at", "version", "file_size", "num_tables", "jurisdiction",
      "read_replication"};

  private D1Databases() {}

  /** A database as agents name it: by uuid or by name, exactly one of them. */
  record Ref(String uuid, String name) {

    /** The reference in {@code field}, checked without I/O; {@code null} when the call names none. */
    static Ref parse(ObjectNode args, String field) throws Refusal {
      String text = Args.string(args, field, 255);
      if (text == null) {
        return null;
      }
      if (Args.UUID.matcher(text).matches()) {
        return new Ref(text.toLowerCase(Locale.ROOT), null);
      }
      if (!NAME.matcher(text).matches()) {
        throw Refusal.badInput("\"" + Args.abbreviate(text) + "\" isn't a D1 database's uuid or name.", "List them "
            + "with cloudflare_d1 view databases.");
      }
      return new Ref(null, text);
    }

    String text() {
      return uuid != null ? uuid : name;
    }
  }

  /** A database Cloudflare answered for a reference, with the details it gave. */
  record Database(String uuid, String name, JsonNode details) {

    ObjectNode node() {
      ObjectNode n = Answers.F.objectNode().put("uuid", uuid);
      if (name != null) {
        n.put("name", name);
      }
      return n;
    }

    /** {@code app (0f2a…)} for the approver. */
    String text() {
      return name == null || name.isEmpty() ? uuid : name + " (" + uuid + ")";
    }
  }

  /** The uuid of a reference, looked up only for a name: a read by uuid sends its request at once. */
  static Database uuid(Call c, Ref ref) throws ConnectorException {
    return ref.uuid() != null ? new Database(ref.uuid(), null, null) : byName(c, ref.name());
  }

  /** The database with its details ({@code GET …/d1/database/{uuid}}), after a lookup of a name. */
  static Database details(Call c, Ref ref) throws ConnectorException {
    String uuid = ref.uuid() != null ? ref.uuid() : byName(c, ref.name()).uuid();
    String account = c.settings().accountId();
    JsonNode d;
    try {
      d = c.api().get(c, c.api().uri("accounts", account, "d1", "database", uuid), "D1").result();
    } catch (CloudflareApi.CloudflareException e) {
      if (e.status == 404) {
        throw ConnectorException.badInput("Cloudflare shows no D1 database " + uuid + " in account " + account
            + " to this token. List them with cloudflare_d1 view databases.");
      }
      throw e;
    }
    return database(d, uuid);
  }

  private static Database byName(Call c, String name) throws ConnectorException {
    String account = c.settings().accountId();
    for (int page = 1; page <= PAGES; page++) {
      Map<String, String> q = new LinkedHashMap<>();
      q.put("name", name);
      q.put("page", String.valueOf(page));
      q.put("per_page", String.valueOf(PER_PAGE));
      JsonNode list = c.api().get(c, c.api().uri(List.of("accounts", account, "d1", "database"), q), "D1").result();
      for (JsonNode d : list) {
        if (name.equals(d.path("name").asString(null))) {
          return database(d, d.path("uuid").asString(""));
        }
      }
      if (list.size() < PER_PAGE) {
        break;
      }
    }
    throw ConnectorException.badInput("Cloudflare shows no D1 database named " + name + " in account " + account
        + " to this token. List them with cloudflare_d1 view databases.");
  }

  private static Database database(JsonNode d, String uuid) throws ConnectorException {
    String id = d.path("uuid").asString("").toLowerCase(Locale.ROOT);
    if (!Args.UUID.matcher(id).matches() || !id.equals(uuid.toLowerCase(Locale.ROOT))) {
      throw ConnectorException.resourceError("Cloudflare answered with a D1 database GateRook can't read.", null);
    }
    return new Database(id, d.path("name").asString(""), Answers.pick(d, FIELDS));
  }
}
