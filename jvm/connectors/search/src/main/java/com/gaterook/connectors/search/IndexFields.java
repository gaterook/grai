package com.gaterook.connectors.search;

import com.gaterook.connectors.search.Args.Refused;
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
 * The fields of search_create_index, and of a schema change on Typesense and Azure AI Search, in one small vocabulary
 * each engine maps to its own: a name, a type of {@link #TYPES}, and what search_query needs of the field — its words
 * searched, filters, facet counts, sorting — and whether documents may leave it out. A flag says what is needed: an
 * engine may give more (Typesense filters every field it indexes), and an engine that can't give it refuses the field.
 */
final class IndexFields {

  static final List<String> TYPES = List.of("string", "string[]", "integer", "number", "boolean", "date");
  static final int MAX = 100;
  private static final Set<String> KEYS = Set.of("name", "type", "search", "filter", "facet", "sort", "optional");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  private IndexFields() {}

  /**
   * One field, normalized.
   *
   * @param search its words are searched: by default for text, never for another type
   */
  record Field(String name, String type, boolean search, boolean filter, boolean facet, boolean sort,
      boolean optional) {

    boolean text() {
      return type.equals("string") || type.equals("string[]");
    }

    boolean list() {
      return type.endsWith("[]");
    }

    /** The field as a change carries it, every flag written out. */
    ObjectNode json() {
      return F.objectNode().put("name", name).put("type", type).put("search", search).put("filter", filter)
          .put("facet", facet).put("sort", sort).put("optional", optional);
    }

    /** {@code title: string, searched, filtered} for the approver. */
    String describe() {
      List<String> parts = new ArrayList<>();
      parts.add(type);
      if (search) {
        parts.add("searched");
      }
      if (filter) {
        parts.add("filtered");
      }
      if (facet) {
        parts.add("faceted");
      }
      if (sort) {
        parts.add("sorted");
      }
      if (optional) {
        parts.add("optional");
      }
      return name + ": " + String.join(", ", parts);
    }
  }

  /**
   * The fields of {@code list}, checked: each an object of the vocabulary, its name by {@code pattern} ({@code rule}
   * says it in words) and once only; {@code null} or missing is none.
   */
  static List<Field> parse(JsonNode list, Pattern pattern, String rule) throws Refused {
    if (list == null || list.isNull()) {
      return List.of();
    }
    if (!list.isArray() || list.isEmpty() || list.size() > MAX) {
      throw new Refused("bad-argument", "fields is a list of 1 to " + MAX + " fields, each with a name and a type.",
          null);
    }
    List<Field> out = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (JsonNode f : list) {
      Field field = field(f, pattern, rule);
      if (!seen.add(field.name())) {
        throw new Refused("bad-argument", "The field " + field.name() + " is in fields twice.", null);
      }
      out.add(field);
    }
    return out;
  }

  /** One field of the vocabulary, checked. */
  static Field field(JsonNode f, Pattern pattern, String rule) throws Refused {
    if (f == null || !f.isObject()) {
      throw new Refused("bad-argument", "Each field is an object with a name and a type.", null);
    }
    for (String key : f.propertyNames()) {
      if (!KEYS.contains(key)) {
        throw new Refused("bad-argument", "A field has name, type, search, filter, facet, sort and optional; not "
            + StoreBackend.shorten(key, 60) + ".", null);
      }
    }
    String name = Args.text(f, "name");
    if (name == null || !pattern.matcher(name).matches()) {
      throw new Refused("bad-argument", "The field " + StoreBackend.shorten(String.valueOf(f.get("name")), 60)
          + " can't be used here: " + rule, null);
    }
    String type = Args.text(f, "type");
    if (type == null || !TYPES.contains(type)) {
      throw new Refused("bad-argument", "The type of " + name + " is one of " + String.join(", ", TYPES) + ".", null);
    }
    boolean text = type.equals("string") || type.equals("string[]");
    Boolean search = flag(f, "search", name);
    if (Boolean.TRUE.equals(search) && !text) {
      throw new Refused("bad-argument", "Only text fields are searched for words: " + name + " is " + type + ".",
          null);
    }
    boolean sort = Boolean.TRUE.equals(flag(f, "sort", name));
    if (sort && type.endsWith("[]")) {
      throw new Refused("bad-argument", "A list can't be sorted by: " + name + " is " + type + ".", null);
    }
    return new Field(name, type, search == null ? text : search, Boolean.TRUE.equals(flag(f, "filter", name)),
        Boolean.TRUE.equals(flag(f, "facet", name)), sort, Boolean.TRUE.equals(flag(f, "optional", name)));
  }

  private static Boolean flag(JsonNode f, String key, String name) throws Refused {
    JsonNode v = f.get(key);
    if (v == null || v.isNull()) {
      return null;
    }
    if (!v.isBoolean()) {
      throw new Refused("bad-argument", key + " of " + name + " is true or false.", null);
    }
    return v.asBoolean();
  }

  /** The fields as a change carries them. */
  static ArrayNode json(List<Field> fields) {
    ArrayNode out = F.arrayNode();
    fields.forEach(f -> out.add(f.json()));
    return out;
  }

  /** The fields of a change, read back as {@link #parse} reads them, without the name rule it was checked by. */
  static List<Field> of(JsonNode list) throws Refused {
    return parse(list, Pattern.compile(".+"), "");
  }
}
