package com.gaterook.connectors.prometheus;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.prometheus.ListAnswers.Item;
import com.gaterook.connectors.prometheus.ListAnswers.Listing;
import java.util.ArrayList;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Select documented status fields and bound cardinality and exemplar results with the standard listing limits. */
final class StatusAnswers {

  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final List<String> HEAD = List.of("numSeries", "numLabelPairs", "chunkCount", "minTime", "maxTime");
  private static final List<String> RANKINGS = List.of("seriesCountByMetricName", "labelValueCountByLabelName",
      "memoryInBytesByLabelName", "seriesCountByLabelValuePair");
  private static final List<String> BUILD = List.of("version", "revision", "branch", "buildDate", "goVersion");
  private static final List<String> RUNTIME = List.of("startTime", "serverTime", "reloadConfigSuccess", "lastConfigTime",
      "corruptionCount", "goroutineCount", "GOMAXPROCS", "GOMEMLIMIT", "storageRetention");

  private StatusAnswers() {}

  static ToolResult read(PromJson.Tree tree, Plan plan, QueryAnswers.Shape shape, PrometheusSettings settings)
      throws ConnectorException {
    boolean exemplar = plan.endpoint == Plan.Endpoint.EXEMPLARS;
    JsonNode data = tree.data();
    if (exemplar ? !data.isArray() && !data.isNull() : !data.isObject()) {
      throw ConnectorException.resourceError("Prometheus returned an invalid data shape for " + plan.tool + ".", null);
    }
    List<Item> items = new ArrayList<>();
    ObjectNode extra = F.objectNode();
    String key;
    boolean more = tree.dropped();
    if (exemplar) {
      key = "exemplars";
      extra.put("start", Plan.iso(plan.start)).put("end", Plan.iso(plan.end));
      outer:
      for (JsonNode series : data) {
        ObjectNode seriesLabels = ListAnswers.labels(series.path("seriesLabels"), shape.maxCellChars());
        for (JsonNode sample : series.path("exemplars")) {
          if (items.size() >= shape.rows()) {
            more = true;
            break outer;
          }
          String timestamp = PromJson.time(sample.path("timestamp"));
          java.time.Instant time;
          try {
            time = java.time.Instant.parse(timestamp);
          } catch (java.time.DateTimeException e) {
            throw ConnectorException.resourceError("Prometheus returned an invalid exemplar timestamp.", null);
          }
          if (time.isBefore(plan.start) || time.isAfter(plan.end)) continue;
          ObjectNode row = F.objectNode().put("timestamp", timestamp)
              .put("value", QueryReader.cell(PromJson.value(sample.path("value")), shape.maxCellChars()));
          row.set("seriesLabels", seriesLabels);
          row.set("labels", ListAnswers.labels(sample.path("labels"), shape.maxCellChars()));
          items.add(new Item(row, row.toString()));
        }
      }
    } else if (plan.endpoint == Plan.Endpoint.TSDB) {
      key = "cardinality";
      ObjectNode head = extra.putObject("headStats");
      for (String name : HEAD) {
        JsonNode v = data.path("headStats").path(name);
        if (v.isIntegralNumber()) head.set(name, v);
      }
      for (String ranking : RANKINGS) {
        for (JsonNode item : data.path(ranking)) {
          if (item.path("name").isString() && item.path("value").isIntegralNumber()) {
            String name = QueryReader.cell(item.path("name").asString(), shape.maxCellChars());
            ObjectNode row = F.objectNode().put("ranking", ranking).put("name", name).put("value", item.path("value").asLong());
            items.add(new Item(row, ranking + " · " + name + " · " + row.path("value").asLong()));
          }
        }
      }
    } else {
      key = "fields";
      boolean build = plan.endpoint == Plan.Endpoint.BUILD_INFO;
      extra.put("section", build ? "build" : "runtime");
      for (String name : build ? BUILD : RUNTIME) {
        JsonNode v = data.path(name);
        if (v.isString() || v.isBoolean() || v.isNumber()) {
          ObjectNode row = F.objectNode().put("name", name);
          row.set("value", v.isString() ? F.stringNode(QueryReader.cell(v.asString(), shape.maxCellChars())) : v);
          items.add(new Item(row, name + " = " + row.path("value").asString()));
        }
      }
    }
    return ListAnswers.fit(new Listing(key, (n, cut) -> n + " " + key, items, false, more, extra, List.of()),
        tree, shape, settings);
  }
}
