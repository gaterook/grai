package com.gaterook.connectors.search;

import com.gaterook.connectors.search.Args.Refused;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** The index-local subset of Algolia synonym and rule objects that can be inspected and replaced through the tools. */
final class AlgoliaRelevance {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{1,128}");
  private static final Set<String> ANCHORS = Set.of("is", "startsWith", "endsWith", "contains");

  private AlgoliaRelevance() {}

  static ObjectNode target(JsonNode args) throws Refused {
    String family = args.path("family").asString("");
    String id = args.path("objectID").asString("");
    if (!Set.of("synonyms", "rules").contains(family) || !args.path("objectID").isString()
        || !ID.matcher(id).matches()) {
      throw invalid("Choose synonyms or rules and one objectID of letters, digits, hyphens or underscores.");
    }
    return F.objectNode().put("family", family).put("objectID", id);
  }

  static ObjectNode spec(JsonNode args) throws Refused {
    ObjectNode out = target(args);
    String action = args.path("action").asString("");
    if ("delete".equals(action) && !args.has("value")) return out.put("action", action);
    if (!"set".equals(action) || !args.path("value").isObject()) {
      throw invalid("Set takes a value. Delete takes only the object's identity.");
    }
    ObjectNode value = (ObjectNode) args.get("value").deepCopy();
    String id = out.path("objectID").asString();
    if (value.has("objectID") && !id.equals(value.get("objectID").asString(""))) {
      throw invalid("The value belongs to a different objectID.");
    }
    value.put("objectID", id);
    validate(out.path("family").asString(), value);
    out.set("value", value);
    return out.put("action", action);
  }

  static void validate(String family, JsonNode value) throws Refused {
    if (!value.isObject() || ServiceHttp.bytes(value).length > 16384) {
      throw invalid("One relevance object is limited to 16 KiB.");
    }
    if ("synonyms".equals(family)) {
      keys(value, Set.of("objectID", "type", "synonyms", "input"));
      String type = value.path("type").asString("");
      boolean directional = "oneWaySynonym".equals(type);
      if (!(directional || "synonym".equals(type)) || directional != value.has("input")
          || directional && !text(value.get("input"), 200)) {
        throw invalid("Use synonym or oneWaySynonym with an input term.");
      }
      JsonNode terms = value.path("synonyms");
      if (!terms.isArray() || terms.size() < (directional ? 1 : 2) || terms.size() > 100) {
        throw invalid("A synonym has 2 to 100 terms, or 1 to 100 targets for a one-way synonym.");
      }
      for (JsonNode term : terms) if (!text(term, 200)) throw invalid("Each synonym term is 1 to 200 characters.");
      return;
    }

    keys(value, Set.of("objectID", "conditions", "consequence", "description", "enabled"));
    if (value.has("enabled") && !value.get("enabled").isBoolean()
        || value.has("description") && !text(value.get("description"), 500)) {
      throw invalid("Use a boolean enabled and a description of up to 500 characters.");
    }
    JsonNode conditions = value.path("conditions");
    if (!conditions.isArray() || conditions.isEmpty() || conditions.size() > 10) {
      throw invalid("A rule requires 1 to 10 text conditions.");
    }
    for (JsonNode condition : conditions) {
      keys(condition, Set.of("pattern", "anchoring", "alternatives"));
      if (!text(condition.path("pattern"), 200) || !ANCHORS.contains(condition.path("anchoring").asString(""))
          || condition.has("alternatives") && !condition.get("alternatives").isBoolean()) {
        throw invalid("A rule condition requires a text pattern and a supported anchoring.");
      }
    }
    JsonNode consequence = value.path("consequence");
    keys(consequence, Set.of("promote", "hide"));
    if (consequence.isEmpty()) throw invalid("A rule must promote or hide at least one record.");
    for (var part : consequence.properties()) {
      boolean promote = part.getKey().equals("promote");
      if (!part.getValue().isArray() || part.getValue().isEmpty() || part.getValue().size() > 100) {
        throw invalid("Promote or hide 1 to 100 records per list.");
      }
      for (JsonNode hit : part.getValue()) {
        keys(hit, promote ? Set.of("objectID", "position") : Set.of("objectID"));
        if (!text(hit.path("objectID"), 256) || promote && (!hit.path("position").isIntegralNumber()
            || !hit.path("position").canConvertToInt() || hit.get("position").asInt() < 0)) {
          throw invalid("Each record has an objectID. A promoted record also needs a nonnegative position.");
        }
      }
    }
  }

  private static void keys(JsonNode value, Set<String> allowed) throws Refused {
    if (!value.isObject() || !allowed.containsAll(value.propertyNames())) {
      throw invalid("This relevance object contains unsupported fields.");
    }
  }

  private static boolean text(JsonNode value, int max) {
    return value.isString() && !value.asString().isBlank() && value.asString().length() <= max
        && value.asString().chars().noneMatch(Character::isISOControl);
  }

  private static Refused invalid(String message) {
    return new Refused("bad-argument", message, null);
  }
}
