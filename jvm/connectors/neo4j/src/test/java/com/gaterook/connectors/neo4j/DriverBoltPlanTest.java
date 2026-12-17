package com.gaterook.connectors.neo4j;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.neo4j.driver.NotificationClassification;
import org.neo4j.driver.NotificationSeverity;
import org.neo4j.driver.Value;
import org.neo4j.driver.Values;
import org.neo4j.driver.internal.summary.InternalGqlNotification;
import org.neo4j.driver.internal.summary.InternalGqlStatusObject;
import org.neo4j.driver.internal.summary.InternalInputPosition;
import org.neo4j.driver.internal.summary.InternalQueryProfile;
import org.neo4j.driver.internal.summary.InternalResultSummary;
import org.neo4j.driver.internal.summary.InternalSummaryCounters;
import org.neo4j.driver.summary.GqlStatusObject;
import org.neo4j.driver.summary.Plan;
import org.neo4j.driver.summary.QueryProfile;
import org.neo4j.driver.summary.QueryType;

/** What the driver's summary becomes behind the Bolt seam: the whole plan, a profile's costs, the notifications. */
class DriverBoltPlanTest {

  record TestPlan(String operatorType, Map<String, Value> arguments, List<String> identifiers,
      List<TestPlan> children) implements Plan {}

  @Test
  void aPlanDeeperThanAStackIsReadWholeWithoutRecursion() {
    TestPlan p = new TestPlan("AllNodesScan@neo4j", Map.of("Details", Values.value("n")), List.of("n"), List.of());
    for (int i = 0; i < 50_000; i++) {
      p = new TestPlan("Filter@neo4j", Map.of("EstimatedRows", Values.value(1.5), "Id", Values.value(i)),
          List.of("n"), List.of(p));
    }
    Bolt.Plan read = DriverBolt.plan(p);
    int depth = 0;
    Bolt.Plan at = read;
    while (!at.children().isEmpty()) {
      assertThat(at.operator()).isEqualTo("Filter");
      assertThat(at.estimatedRows()).isEqualTo(1.5);
      at = at.children().getFirst();
      depth++;
    }
    assertThat(depth).isEqualTo(50_000);
    assertThat(at.operator()).isEqualTo("AllNodesScan");
    assertThat(at.details()).isEqualTo("n");
    assertThat(at.profile()).isNull();
  }

  @Test
  void branchesKeepTheirOrderAndArgumentsTheirValues() {
    TestPlan left = new TestPlan("NodeByLabelScan@movies", Map.of("Details", Values.value("a:Person")),
        List.of("a"), List.of());
    TestPlan right = new TestPlan("NodeIndexSeek@movies", Map.of("Details", Values.value("RANGE INDEX b:Item(i) "
        + "WHERE i = $p"), "EstimatedRows", Values.value("not a number")), List.of("b"), List.of());
    Bolt.Plan read = DriverBolt.plan(new TestPlan("CartesianProduct@movies", Map.of("Order", Values.value("a.x ASC"),
        "Details", Values.value(42)), List.of("a", "b"), List.of(left, right)));
    assertThat(read.operator()).isEqualTo("CartesianProduct");
    assertThat(read.details()).as("the server decides what a value holds").isEqualTo("42");
    assertThat(read.arguments().get("Order").asString()).isEqualTo("a.x ASC");
    assertThat(read.identifiers()).containsExactly("a", "b");
    assertThat(read.children()).extracting(Bolt.Plan::operator).containsExactly("NodeByLabelScan", "NodeIndexSeek");
    assertThat(read.children().get(1).estimatedRows()).isNull();
  }

  /** An operator of a profile as Bolt carries it; the driver's own converter reads it. */
  private static Map<String, Object> profiled(String operator, long rows, long dbHits, Long timeNanos,
      List<Map<String, Object>> children) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("operatorType", operator);
    m.put("args", Map.of("Rows", rows, "DbHits", dbHits));
    m.put("identifiers", List.of());
    m.put("children", children);
    m.put("dbHits", dbHits);
    m.put("rows", rows);
    m.put("pageCacheHits", 3L);
    if (timeNanos != null) {
      m.put("time", timeNanos);
    }
    return m;
  }

  @Test
  void aProfileCarriesWhatEachOperatorCostAndTheNotificationsTheirKindAndPlace() {
    Map<String, Object> seek = profiled("NodeIndexSeek@neo4j", 1, 2, 3_000_000L, List.of());
    QueryProfile top = InternalQueryProfile.PROFILE_FROM_VALUE.apply(Values.value(profiled("ProduceResults@neo4j", 1,
        0, null, List.of(seek))));
    Set<GqlStatusObject> statuses = new LinkedHashSet<>();
    statuses.add(new InternalGqlStatusObject("00000", "note: successful completion", Map.of()));
    for (int i = 0; i < 60; i++) {
      statuses.add(new InternalGqlNotification("03N90", "info: cartesian product " + i, Map.of(),
          new InternalInputPosition(8, 1, 9), NotificationSeverity.INFORMATION, "INFORMATION",
          NotificationClassification.PERFORMANCE, "PERFORMANCE", "Neo.ClientNotification.Statement.CartesianProduct",
          "title", "description"));
    }
    Bolt.Summary s = DriverBolt.summary(new InternalResultSummary(null, null, null, QueryType.READ_ONLY,
        InternalSummaryCounters.EMPTY_STATS, null, top, List.of(), statuses, 0, 0));
    assertThat(s.queryType()).isEqualTo("r");
    assertThat(s.updates()).isFalse();
    assertThat(s.plan().operator()).isEqualTo("ProduceResults");
    assertThat(s.plan().profile()).isEqualTo(new Bolt.Profile(1L, 0L, 3L, null, null));
    assertThat(s.plan().children().getFirst().profile()).isEqualTo(new Bolt.Profile(1L, 2L, 3L, null,
        Duration.ofMillis(3)));
    assertThat(s.notifications()).hasSize(DriverBolt.MAX_NOTES);
    assertThat(s.notifications().getFirst()).isEqualTo(new Bolt.Note("03N90", "info: cartesian product 0",
        "info: cartesian product 0", "INFORMATION", "PERFORMANCE", 1, 9));
    // A plan without a profile is a plan alone.
    List<TestPlan> none = new ArrayList<>();
    Bolt.Summary plain = DriverBolt.summary(new InternalResultSummary(null, null, null, QueryType.READ_WRITE,
        InternalSummaryCounters.EMPTY_STATS, new TestPlan("Create@neo4j", Map.of(), List.of(), none), null,
        List.of(), Set.of(), 0, 0));
    assertThat(plain.queryType()).isEqualTo("rw");
    assertThat(plain.plan().profile()).isNull();
    assertThat(plain.notifications()).isEmpty();
  }
}
