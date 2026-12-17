package com.gaterook.connectors.http;

import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.NullNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code http_graphql_schema}: a bounded summary of a GraphQL schema by introspection, from one of two fixed query
 * documents. Without a type, the root operation types, the query and mutation root fields with their arguments and
 * types, and the names and kinds of the other types; with one, that type in full: its description, fields with their
 * arguments, input fields, enum values, interfaces and possible types, deprecations included. A whole introspection
 * result is often larger than a call may answer (a large public schema takes megabytes); these documents ask for
 * what an agent needs to write an operation, and every list is cut at the call's row limit, every description and
 * default value at {@value #TEXT} characters.
 *
 * <p>Introspection runs on the server like any query: a server that turns it off (common in production) answers with
 * errors, which the result reports as they came. Everything in the answer is the server's, untrusted data; names that
 * aren't GraphQL names and texts are sanitized.
 */
final class GraphqlSchema {

  /** Descriptions and default values are cut here, in characters. */
  static final int TEXT = 500;
  /** Arguments named per field. */
  static final int MAX_ARGUMENTS = 100;

  private static final Pattern NAME = Pattern.compile("[_A-Za-z][_0-9A-Za-z]*");
  private static final Set<String> BUILT_IN_SCALARS = Set.of("String", "Int", "Float", "Boolean", "ID");

  private static final String TYPE_REF = """
      fragment TypeRef on __Type {
        kind name ofType { kind name ofType { kind name ofType { kind name ofType {
          kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } }
      }
      """;

  /** The root operation types with their fields, and every type's name and kind. */
  static final String SUMMARY = """
      query GateRookSchema {
        __schema {
          queryType { ...RootType }
          mutationType { ...RootType }
          subscriptionType { name }
          types { name kind }
        }
      }
      fragment RootType on __Type {
        name
        fields {
          name
          args { name defaultValue type { ...TypeRef } }
          type { ...TypeRef }
        }
      }
      """ + TYPE_REF;

  /** One type in full. */
  static final String TYPE = """
      query GateRookType($name: String!) {
        __type(name: $name) {
          kind name description
          fields(includeDeprecated: true) {
            name description isDeprecated deprecationReason
            args { name description defaultValue type { ...TypeRef } }
            type { ...TypeRef }
          }
          inputFields { name description defaultValue type { ...TypeRef } }
          interfaces { name }
          possibleTypes { name }
          enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
        }
      }
      """ + TYPE_REF;

  private GraphqlSchema() {}

  /** The document a call sends: {@link #TYPE} for one type, {@link #SUMMARY} without. */
  static String document(String type) {
    return type == null ? SUMMARY : TYPE;
  }

  static JsonNode variables(String type) {
    return type == null ? null : JsonNodeFactory.instance.objectNode().put("name", type);
  }

  /** Whether a stored document is one of this tool's own. */
  static boolean own(String document) {
    return SUMMARY.equals(document) || TYPE.equals(document);
  }

  /** The summary of an answer; {@code type} is the type asked for, or {@code null}. */
  static ToolResult read(String shownUrl, ResponseReader.Answer a, Limits limits, String type) {
    ToolResult base = ResponseReader.read("POST", shownUrl, a, limits.maxResponseBytes());
    ObjectNode b = (ObjectNode) base.structuredContent();
    ObjectNode s = JsonNodeFactory.instance.objectNode();
    s.set("status", b.get("status"));
    s.set("ok", b.get("ok"));
    s.set("url", b.get("url"));
    s.set("contentType", b.get("contentType"));
    Summary out = new Summary(Math.max(1, limits.maxRows()));
    JsonNode json = b.get("json");
    StringBuilder lines = new StringBuilder(firstLine(base));
    if (GraphqlAnswer.response(json)) {
      JsonNode errors = json.get("errors");
      boolean failed = errors != null && errors.isArray() && !errors.isEmpty();
      JsonNode data = json.path("data");
      if (type == null) {
        out.schema(data.path("__schema"), s, lines, failed);
      } else {
        out.type(data.path("__type"), type, s, lines, failed);
      }
      s.set("errors", errors == null ? NullNode.getInstance() : errors);
      if (failed) {
        JsonNode message = errors.get(0).path("message");
        lines.append("\nErrors: ").append(errors.size());
        if (message.isString()) {
          lines.append(". First: ").append(GraphqlAnswer.cut(OutputSanitizer.sanitize(message.asString()), 300));
        }
      }
    } else {
      s.putNull("errors");
      s.set("json", json == null ? NullNode.getInstance() : json);
      s.set("text", b.get("text"));
      s.set("binary", b.get("binary"));
      out.notes.add("The answer isn't a GraphQL response, so there is no schema to read: see its status and body.");
    }
    s.set("bytes", b.get("bytes"));
    boolean truncated = b.path("truncated").asBoolean(false) || out.cut;
    s.put("truncated", truncated);
    if (b.path("truncated").asBoolean(false)) {
      s.set("truncatedReason", b.get("truncatedReason"));
      out.notes.add("The answer is larger than the size limit, so it isn't read: ask for one type with type.");
    } else if (out.cut) {
      s.put("truncatedReason", "row_limit");
    } else {
      s.putNull("truncatedReason");
    }
    s.set("redirect", b.get("redirect"));
    ArrayNode notes = s.putArray("notes");
    out.notes.forEach(notes::add);
    s.set("elapsedMs", b.get("elapsedMs"));
    for (String note : out.notes) {
      lines.append('\n').append(note);
    }
    return ToolResult.json(s, bounded(lines.toString(), s, limits.maxResponseBytes()));
  }

  /** The first line of {@link ResponseReader}'s text, and a redirect it reports. */
  private static String firstLine(ToolResult base) {
    String text = base.content().isEmpty() ? "" : base.content().getFirst().text();
    int end = text.indexOf("\n\n");
    return end < 0 ? text : text.substring(0, end);
  }

  /** The text, cut to what the size limit leaves next to the structured content. */
  private static String bounded(String text, ObjectNode s, long maxBytes) {
    long room = maxBytes - JsonText.compact(s).getBytes(StandardCharsets.UTF_8).length - 64;
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    if (bytes.length <= room) {
      return text;
    }
    int end = text.indexOf('\n');
    String first = end < 0 ? text : text.substring(0, end);
    if (room <= first.length() * 3L + 64) {
      return first + "\nThe schema is in structuredContent.";
    }
    long n = 0;
    int i = 0;
    while (i < text.length()) {
      int cp = text.codePointAt(i);
      int len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
      if (n + len > room - 64) {
        break;
      }
      n += len;
      i += Character.charCount(cp);
    }
    return text.substring(0, i) + "\n… the rest is in structuredContent.";
  }

  /** One summary's lists, with what was cut. */
  private static final class Summary {
    final int maxRows;
    final List<String> notes = new ArrayList<>();
    boolean cut;

    Summary(int maxRows) {
      this.maxRows = maxRows;
    }

    void schema(JsonNode schema, ObjectNode s, StringBuilder lines, boolean failed) {
      if (!schema.isObject()) {
        notes.add(failed ? "No schema came back: the server may not allow introspection (servers often turn it off "
            + "in production). See errors." : "The answer has no schema (data.__schema).");
        s.putNull("queryType");
        s.putNull("mutationType");
        s.putNull("subscriptionType");
        s.putArray("query");
        s.putArray("mutation");
        s.putArray("types");
        s.put("typeCount", 0);
        return;
      }
      String query = name(schema.path("queryType").path("name"));
      String mutation = name(schema.path("mutationType").path("name"));
      String subscription = name(schema.path("subscriptionType").path("name"));
      s.put("queryType", query);
      s.put("mutationType", mutation);
      s.put("subscriptionType", subscription);
      ArrayNode queryFields = fields(schema.path("queryType").path("fields"), false, "Query fields");
      ArrayNode mutationFields = fields(schema.path("mutationType").path("fields"), false, "Mutation fields");
      s.set("query", queryFields);
      s.set("mutation", mutationFields);
      ArrayNode types = s.putArray("types");
      int count = 0;
      for (JsonNode t : schema.path("types")) {
        String typeName = name(t.path("name"));
        if (typeName == null || typeName.startsWith("__") || BUILT_IN_SCALARS.contains(typeName)) {
          continue;
        }
        count++;
        if (types.size() < maxRows) {
          types.addObject().put("name", typeName).put("kind", name(t.path("kind")));
        }
      }
      s.put("typeCount", count);
      if (count > types.size()) {
        cut = true;
        notes.add("Types: the first " + types.size() + " of " + count + " (the call's row limit).");
      }
      if (query != null) {
        lines.append("\nQuery (").append(query).append("): ").append(signatures(queryFields));
      }
      if (mutation != null) {
        lines.append("\nMutation (").append(mutation).append("): ").append(signatures(mutationFields));
      } else {
        lines.append("\nNo mutations.");
      }
      if (subscription != null) {
        lines.append("\nSubscription (").append(subscription).append("): GateRook doesn't run subscriptions.");
      }
      List<String> named = new ArrayList<>();
      for (JsonNode t : types) {
        named.add(t.path("name").asString() + " " + t.path("kind").asString(""));
      }
      lines.append("\nTypes (").append(count).append(", introspection types and built-in scalars left out): ")
          .append(String.join(", ", named)).append(". Ask for one with type.");
    }

    void type(JsonNode t, String asked, ObjectNode s, StringBuilder lines, boolean failed) {
      if (!t.isObject()) {
        s.putNull("type");
        notes.add(failed ? "No type came back: see errors." : "The schema has no type named " + asked + ".");
        return;
      }
      ObjectNode o = s.putObject("type");
      String typeName = name(t.path("name"));
      String kind = name(t.path("kind"));
      o.put("name", typeName);
      o.put("kind", kind);
      o.put("description", text(t.path("description")));
      lines.append('\n').append(kind).append(' ').append(typeName);
      if (o.path("description").isString()) {
        lines.append(": ").append(o.path("description").asString());
      }
      if (t.path("fields").isArray()) {
        ArrayNode fields = fields(t.get("fields"), true, "Fields");
        o.set("fields", fields);
        for (JsonNode f : fields) {
          lines.append("\n  ").append(signature(f));
        }
      }
      if (t.path("inputFields").isArray()) {
        ArrayNode inputs = o.putArray("inputFields");
        for (JsonNode f : t.get("inputFields")) {
          if (inputs.size() >= maxRows) {
            cutList("Input fields", inputs.size(), t.get("inputFields").size());
            break;
          }
          ObjectNode input = inputs.addObject();
          input.put("name", name(f.path("name")));
          input.put("type", typeRef(f.get("type"), 0));
          putText(input, "defaultValue", f.path("defaultValue"));
          putText(input, "description", f.path("description"));
          lines.append("\n  ").append(input.path("name").asString()).append(": ").append(input.path("type").asString())
              .append(input.path("defaultValue").isString() ? " = " + input.path("defaultValue").asString() : "");
        }
      }
      if (t.path("enumValues").isArray()) {
        ArrayNode values = o.putArray("enumValues");
        for (JsonNode v : t.get("enumValues")) {
          if (values.size() >= maxRows) {
            cutList("Enum values", values.size(), t.get("enumValues").size());
            break;
          }
          ObjectNode value = values.addObject();
          value.put("name", name(v.path("name")));
          putText(value, "description", v.path("description"));
          deprecation(value, v);
          lines.append("\n  ").append(value.path("name").asString()).append(deprecated(value));
        }
      }
      names(t.path("interfaces"), o, "interfaces", "Interfaces", lines, "\nImplements: ");
      names(t.path("possibleTypes"), o, "possibleTypes", "Possible types", lines, "\nPossible types: ");
    }

    /** Fields with their arguments and types; {@code detailed} adds descriptions and deprecations. */
    private ArrayNode fields(JsonNode list, boolean detailed, String what) {
      ArrayNode out = JsonNodeFactory.instance.arrayNode();
      if (!list.isArray()) {
        return out;
      }
      for (JsonNode f : list) {
        if (out.size() >= maxRows) {
          cutList(what, out.size(), list.size());
          break;
        }
        ObjectNode field = out.addObject();
        field.put("name", name(f.path("name")));
        field.put("type", typeRef(f.get("type"), 0));
        if (detailed) {
          putText(field, "description", f.path("description"));
          deprecation(field, f);
        }
        ArrayNode args = field.putArray("args");
        for (JsonNode arg : f.path("args")) {
          if (args.size() >= MAX_ARGUMENTS) {
            cutList("Arguments of " + field.path("name").asString(), args.size(), f.path("args").size());
            break;
          }
          ObjectNode argument = args.addObject();
          argument.put("name", name(arg.path("name")));
          argument.put("type", typeRef(arg.get("type"), 0));
          putText(argument, "defaultValue", arg.path("defaultValue"));
          if (detailed) {
            putText(argument, "description", arg.path("description"));
          }
        }
      }
      return out;
    }

    private void names(JsonNode list, ObjectNode o, String key, String what, StringBuilder lines, String label) {
      if (!list.isArray()) {
        return;
      }
      ArrayNode out = o.putArray(key);
      List<String> shown = new ArrayList<>();
      for (JsonNode n : list) {
        if (out.size() >= maxRows) {
          cutList(what, out.size(), list.size());
          break;
        }
        String typeName = name(n.path("name"));
        out.add(typeName);
        shown.add(typeName);
      }
      if (!shown.isEmpty()) {
        lines.append(label).append(String.join(", ", shown));
      }
    }

    private void cutList(String what, int shown, int all) {
      cut = true;
      notes.add(what + ": the first " + shown + " of " + all + " (the call's row limit"
          + (what.startsWith("Arguments") ? ", " + MAX_ARGUMENTS + " arguments a field" : "") + ").");
    }
  }

  /** {@code orders(first: Int = 10, after: String): OrderConnection!}, separated by "; ". */
  private static String signatures(ArrayNode fields) {
    List<String> out = new ArrayList<>();
    fields.forEach(f -> out.add(signature(f)));
    return out.isEmpty() ? "none" : String.join("; ", out);
  }

  private static String signature(JsonNode f) {
    StringBuilder out = new StringBuilder(f.path("name").asString(""));
    JsonNode args = f.path("args");
    if (args.isArray() && !args.isEmpty()) {
      List<String> parts = new ArrayList<>();
      for (JsonNode a : args) {
        parts.add(a.path("name").asString("") + ": " + a.path("type").asString("")
            + (a.path("defaultValue").isString() ? " = " + a.path("defaultValue").asString() : ""));
      }
      out.append('(').append(String.join(", ", parts)).append(')');
    }
    out.append(": ").append(f.path("type").asString("")).append(deprecated(f));
    return out.toString();
  }

  private static String deprecated(JsonNode o) {
    JsonNode d = o.path("deprecated");
    return d.isString() ? " (deprecated: " + d.asString() + ")" : d.asBoolean(false) ? " (deprecated)" : "";
  }

  private static void deprecation(ObjectNode out, JsonNode in) {
    if (in.path("isDeprecated").asBoolean(false)) {
      String reason = text(in.path("deprecationReason"));
      if (reason == null) {
        out.put("deprecated", true);
      } else {
        out.put("deprecated", reason);
      }
    }
  }

  /** {@code [Order!]!} from an introspection type reference; {@code ?} for one that doesn't make sense. */
  static String typeRef(JsonNode t, int depth) {
    if (t == null || !t.isObject() || depth > 16) {
      return "?";
    }
    return switch (t.path("kind").asString("")) {
      case "NON_NULL" -> typeRef(t.get("ofType"), depth + 1) + "!";
      case "LIST" -> "[" + typeRef(t.get("ofType"), depth + 1) + "]";
      default -> {
        String n = name(t.path("name"));
        yield n == null ? "?" : n;
      }
    };
  }

  /** A name the server gave: a GraphQL name as it is, anything else sanitized and cut. */
  private static String name(JsonNode n) {
    if (n == null || !n.isString()) {
      return null;
    }
    String v = n.asString();
    return NAME.matcher(v).matches() && v.length() <= 256 ? v : GraphqlAnswer.cut(OutputSanitizer.sanitize(v), 256);
  }

  /** A description or a default value: sanitized and cut at {@link #TEXT}, or {@code null}. */
  private static String text(JsonNode n) {
    if (n == null || !n.isString() || n.asString().isBlank()) {
      return null;
    }
    return GraphqlAnswer.cut(OutputSanitizer.sanitize(n.asString()), TEXT);
  }

  private static void putText(ObjectNode out, String key, JsonNode value) {
    String t = text(value);
    if (t != null) {
      out.put(key, t);
    }
  }
}
