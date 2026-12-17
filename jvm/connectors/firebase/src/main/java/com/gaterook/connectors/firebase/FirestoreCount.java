package com.gaterook.connectors.firebase;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The arguments of {@code firestore_count} as the body of {@code runAggregationQuery}, checked without I/O: the
 * collection or collection group and the filters of {@code firestore_query}, read by {@link FirestoreQuery} with its
 * checks of the connection's list, and one to five aggregations, each a count of the documents or the sum or the
 * average of a field over them.
 *
 * <p>Every count carries {@code upTo}, at most {@link #MAX_COUNT}. Firestore bills an aggregation one document read per
 * batch of up to 1,000 index entries it matches, so a count bills at most 100 reads, and a count that reaches its
 * {@code upTo} only says that there are at least that many documents. A sum or an average reads every index entry the
 * filters match, within the call's time. The query goes without an ordering: an aggregation doesn't page, and
 * Firestore orders by the fields of inequality filters and the document's name by itself.
 */
record FirestoreCount(FirestoreQuery query, List<Aggregation> aggregations, ObjectNode body) {

  /**
   * One aggregation: {@code count} up to {@code upTo}, or {@code sum} or {@code avg} of {@code field} (canonical, its
   * names in {@code names}); {@code alias} names its result.
   */
  record Aggregation(String op, String alias, String field, List<String> names, long upTo) {

    Aggregation {
      names = names == null ? List.of() : List.copyOf(names);
    }

    boolean count() {
      return op.equals("count");
    }
  }

  static final Set<String> OPS = Set.of("count", "sum", "avg");
  /** Firestore runs one to five aggregations in one query. */
  static final int MAX_AGGREGATIONS = 5;
  /** Where a count stops: 100 batches of Firestore's 1,000 index entries. */
  static final long MAX_COUNT = 100_000;
  /** The answer of an aggregation is a few numbers; more than this is no answer. */
  static final long MAX_ANSWER = 64 * 1024;
  /** What stands for a value that masking took out, as the core shows it. */
  static final String MASKED = "‹masked›";
  /** An alias: a simple field name. */
  private static final Pattern ALIAS = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,63}");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  FirestoreCount {
    aggregations = List.copyOf(aggregations);
  }

  static FirestoreCount of(JsonNode args, FirestoreSettings s) throws Refusal {
    for (String paged : List.of("orderBy", "limit", "cursor")) {
      if (args.has(paged)) {
        throw Refusal.bad("firestore_count takes no " + paged + ": it aggregates every document the filters match.",
            "Use firestore_query for documents in an order, a page at a time.");
      }
    }
    FirestoreQuery query = FirestoreQuery.of(args, s);
    List<Aggregation> aggregations = aggregations(args.path("aggregations"));
    ObjectNode structured = query.structuredQuery().deepCopy();
    structured.remove("orderBy");
    ObjectNode body = F.objectNode();
    ObjectNode aggregation = body.putObject("structuredAggregationQuery");
    aggregation.set("structuredQuery", structured);
    ArrayNode list = aggregation.putArray("aggregations");
    for (Aggregation a : aggregations) {
      ObjectNode n = list.addObject().put("alias", a.alias());
      if (a.count()) {
        // An int64 in Google's JSON: its digits as text.
        n.putObject("count").put("upTo", Long.toString(a.upTo()));
      } else {
        n.putObject(a.op()).putObject("field").put("fieldPath", a.field());
      }
    }
    return new FirestoreCount(query, aggregations, body);
  }

  /** The aggregations asked for, or one count; aliases checked, the missing ones given. */
  private static List<Aggregation> aggregations(JsonNode given) throws Refusal {
    if (given.isMissingNode() || given.isNull()) {
      return List.of(new Aggregation("count", "count", null, null, MAX_COUNT));
    }
    if (!given.isArray() || given.isEmpty() || given.size() > MAX_AGGREGATIONS) {
      throw Refusal.bad("aggregations must be a list of 1 to " + MAX_AGGREGATIONS + " aggregations, such as "
          + "[{\"op\": \"count\"}, {\"op\": \"sum\", \"field\": \"total\"}].", null);
    }
    // The aliases given come first: a name chosen for another aggregation never takes one of them.
    Set<String> taken = new HashSet<>();
    int i = 0;
    for (JsonNode a : given) {
      String at = "aggregations[" + i++ + "]";
      if (!a.isObject()) {
        throw Refusal.bad(at + " must be an object such as {\"op\": \"count\"}.", null);
      }
      JsonNode alias = a.get("alias");
      if (alias == null || alias.isNull()) {
        continue;
      }
      String name = alias.isString() ? alias.asString() : "";
      if (!ALIAS.matcher(name).matches() || FieldPaths.problem(name) != null || name.equals(FieldPaths.NAME)) {
        throw Refusal.bad(at + ".alias must be a name of letters, digits and _ that doesn't start with a digit, at "
            + "most 64 characters, and isn't __…__.", null);
      }
      if (!taken.add(name)) {
        throw Refusal.bad("The alias " + name + " is given twice.", "Give each aggregation a name of its own, or "
            + "leave alias out.");
      }
    }
    List<Aggregation> out = new ArrayList<>();
    i = 0;
    for (JsonNode a : given) {
      String at = "aggregations[" + i++ + "]";
      String op = a.path("op").isString() ? a.get("op").asString() : null;
      if (op == null || !OPS.contains(op)) {
        throw Refusal.bad(at + ".op must be count, sum or avg.", null);
      }
      JsonNode f = a.get("field");
      boolean hasField = f != null && !f.isNull();
      String field = null;
      List<String> names = null;
      if (op.equals("count")) {
        if (hasField) {
          throw Refusal.bad(at + ": count takes no field, it counts documents.", "Use sum or avg for the values of a "
              + "field.");
        }
      } else {
        if (!hasField || !f.isString()) {
          throw Refusal.bad(at + ": " + op + " needs the field whose numbers it aggregates, such as total.", null);
        }
        names = FieldPaths.segments(f.asString());
        field = FieldPaths.join(names);
        if (field.equals(FieldPaths.NAME)) {
          throw Refusal.bad(at + ": " + op + " aggregates the numbers of a field, and __name__ holds none.", null);
        }
      }
      long upTo = op.equals("count") ? MAX_COUNT : 0;
      JsonNode u = a.get("upTo");
      if (u != null && !u.isNull()) {
        if (!op.equals("count")) {
          throw Refusal.bad(at + ": upTo goes with count only.", null);
        }
        if (!u.isIntegralNumber() || !u.canConvertToLong() || u.asLong() < 1 || u.asLong() > MAX_COUNT) {
          throw Refusal.bad(at + ".upTo must be a whole number from 1 to " + MAX_COUNT + ".", null);
        }
        upTo = u.asLong();
      }
      JsonNode alias = a.get("alias");
      String name;
      if (alias != null && !alias.isNull()) {
        name = alias.asString();
      } else {
        name = op;
        for (int n = 2; taken.contains(name); n++) {
          name = op + "_" + n;
        }
        taken.add(name);
      }
      out.add(new Aggregation(op, name, field, names, upTo));
    }
    return out;
  }

  /**
   * The aggregations with their values as plain JSON, in the order asked; a count with its {@code upTo} and whether it
   * reached it ({@code atLeast}), when it says only that there are at least that many. A sum or an average is masked
   * as the endpoint masks its field in a document ({@link #masked}).
   *
   * @param fields Firestore's {@code aggregateFields}, or {@code null} when its answer held no result: what nothing
   *               aggregates to, a count and a sum of 0 and an average of {@code null}
   * @param who    who answered, for messages: {@code Firestore} or the emulator
   */
  ArrayNode results(JsonNode fields, String documents, ExecContext ctx, String who) throws ConnectorException {
    ArrayNode out = F.arrayNode();
    for (Aggregation a : aggregations) {
      JsonNode raw;
      if (fields == null) {
        raw = a.op().equals("avg") ? F.objectNode().putNull("nullValue") : F.objectNode().put("integerValue", "0");
      } else {
        raw = fields.get(a.alias());
        if (raw == null) {
          throw ConnectorException.resourceError(who + " answered without the result of " + a.alias() + ".", null);
        }
      }
      JsonNode value = FirestoreValues.plain(raw, documents, ctx.limits().maxCellChars(), 0);
      if (!value.isNumber() && !value.isString() && !value.isNull()) {
        throw ConnectorException.resourceError(who + " answered " + a.alias() + " with something that isn't a "
            + "number.", null);
      }
      if (!a.count()) {
        value = masked(a.names(), value, ctx);
      }
      ObjectNode n = out.addObject().put("alias", a.alias()).put("op", a.op());
      if (a.field() != null) {
        n.put("field", a.field());
      }
      n.set("value", value);
      if (a.count()) {
        n.put("upTo", a.upTo());
        n.put("atLeast", reached(raw.path("integerValue"), a.upTo()));
      }
    }
    return out;
  }

  /**
   * {@code value} as the core would mask it at the field {@code names} of a document: a sum or an average over the one
   * document a filter keeps is that document's value, so a field the endpoint masks in documents comes back masked
   * here too ({@code ExecContext.masked}).
   */
  static JsonNode masked(List<String> names, JsonNode value, ExecContext ctx) {
    if (names.isEmpty() || value.isNull()) {
      return value;
    }
    ObjectNode doc = F.objectNode();
    ObjectNode at = doc;
    for (String name : names.subList(0, names.size() - 1)) {
      at = at.putObject(name);
    }
    at.set(names.getLast(), value);
    JsonNode shown = ctx.masked(doc);
    for (String name : names) {
      if (shown == null || !shown.isObject()) {
        // A map above the field was masked whole.
        return shown == null ? F.stringNode(MASKED) : shown;
      }
      shown = shown.get(name);
    }
    return shown == null || shown.isContainer() ? F.stringNode(MASKED) : shown;
  }

  /** Whether a count Firestore returned is its {@code upTo}: it stopped there. */
  private static boolean reached(JsonNode n, long upTo) {
    if (n.isIntegralNumber()) {
      return n.canConvertToLong() && n.asLong() >= upTo;
    }
    try {
      return n.isString() && Long.parseLong(n.asString()) >= upTo;
    } catch (NumberFormatException e) {
      return false;
    }
  }

  /** {@code 12 documents in users.}, or a line per aggregation. */
  String text(ArrayNode results) {
    if (results.size() == 1 && results.get(0).path("op").asString("").equals("count")) {
      JsonNode r = results.get(0);
      String documents = documents(r.path("value").asLong(0));
      return r.path("atLeast").asBoolean(false)
          ? "At least " + documents + " in " + query.target() + ": the count stops there."
          : documents + " in " + query.target() + ".";
    }
    StringBuilder text = new StringBuilder(query.target()).append(':');
    for (JsonNode r : results) {
      JsonNode v = r.path("value");
      String value = v.isString() ? v.asString() : v.toString();
      text.append('\n').append(r.path("alias").asString("")).append(": ");
      switch (r.path("op").asString("")) {
        case "count" -> text.append(r.path("atLeast").asBoolean(false)
            ? "at least " + documents(v.asLong(0)) + " (the count stops there)" : documents(v.asLong(0)));
        case "sum" -> text.append(value).append(" (the sum of ").append(r.path("field").asString("")).append(')');
        default -> text.append(v.isNull() ? "none (no document has a number in " + r.path("field").asString("") + ")"
            : value + " (the average of " + r.path("field").asString("") + ")");
      }
    }
    return text.toString();
  }

  private static String documents(long n) {
    return n + (n == 1 ? " document" : " documents");
  }
}
