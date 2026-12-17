package com.gaterook.connectors.logs;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class SearchPipelinesTest {

  @Test
  void onlyBoundedSingleIndexTableReadsUseTheReadTool() {
    for (boolean elastic : List.of(true, false)) {
      String tool = elastic ? "elasticsearch_query" : "opensearch_query";
      String path = elastic ? "/_query" : "/_plugins/_ppl";
      String first = elastic ? "FROM app-logs" : "source = `app-logs`";
      String last = elastic ? " LIMIT 20 " : " head 20 ";
      String fields = elastic ? " KEEP level, message " : " fields level, message ";
      for (String query : List.of(first + "|" + last, first + "|" + fields + "|" + last)) {
        String body = TestCtx.JSON.createObjectNode().put("query", query).toString();
        assertThat(SearchPipelines.read(tool, "POST", path, "application/json", body)).isTrue();
        assertThat(SearchPipelines.read(tool, "POST", path + "?format=csv", "application/json", body)).isFalse();
        assertThat(SearchPipelines.read(tool, "POST", path, "application/json",
            body.replace("{", "{\"query\":\"other query\","))).isFalse();
      }
      for (String query : List.of(first, first + "|" + last + " extra", first + "| join remote |" + last,
          first + "|" + fields + "| head 1|" + last, first + "| " + last.trim() + "00", first + ",other|" + last)) {
        assertThat(SearchPipelines.read(tool, "POST", path, "application/json",
            TestCtx.JSON.createObjectNode().put("query", query).toString())).as(query).isFalse();
      }
    }
  }
}
