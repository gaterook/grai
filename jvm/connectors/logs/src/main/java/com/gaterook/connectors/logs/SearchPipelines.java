package com.gaterook.connectors.logs;

import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Restricted, local PPL and ES|QL table reads. Every admitted stage is a fixed production. */
final class SearchPipelines {

  private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
      .build();
  private static final String INDEX = "[a-z0-9][a-z0-9_-]{0,254}";
  private static final String FIELD = "[a-zA-Z_@][a-zA-Z0-9_@.]{0,127}";
  private static final Pattern ES_FROM = Pattern.compile("(?i:FROM) +" + INDEX);
  private static final Pattern PPL_FROM = Pattern.compile("(?i:source) *= *(" + INDEX + "|`" + INDEX + "`)");
  private static final Pattern FIELDS = Pattern.compile(FIELD + "(?: *, *" + FIELD + "){0,15}");
  private static final Pattern LIMIT = Pattern.compile("(?:[1-9][0-9]{0,2}|1000)");

  private SearchPipelines() {}

  static boolean read(String tool, String method, String target, String contentType, String body) {
    boolean es = tool.equals("elasticsearch_query") && target.equals("/_query");
    boolean ppl = tool.equals("opensearch_query") && target.equals("/_plugins/_ppl");
    if ((!es && !ppl) || !method.equals("POST") || !contentType.equals("application/json")
        || body == null || body.length() > 8192) return false;
    JsonNode request;
    try {
      request = JSON.readTree(body);
    } catch (JacksonException e) {
      return false;
    }
    if (!request.isObject() || request.size() != 1 || !request.path("query").isString()) return false;
    String query = request.path("query").asString();
    if (query.length() > 4096 || query.chars().anyMatch(c -> c < 32 || c > 126)) return false;
    String[] stages = query.split("\\|", -1);
    if (stages.length < 2 || stages.length > 3
        || !(es ? ES_FROM : PPL_FROM).matcher(stages[0].trim()).matches()) return false;
    if (stages.length == 3 && !argument(stages[1], es ? "KEEP" : "fields", FIELDS)) return false;
    return argument(stages[stages.length - 1], es ? "LIMIT" : "head", LIMIT);
  }

  private static boolean argument(String stage, String keyword, Pattern allowed) {
    String trimmed = stage.trim();
    int space = trimmed.indexOf(' ');
    return space >= 1 && trimmed.substring(0, space).equalsIgnoreCase(keyword)
        && allowed.matcher(trimmed.substring(space + 1).trim()).matches();
  }
}
