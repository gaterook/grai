package com.gaterook.connectors.sql;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Env;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Which tables a PostgreSQL statement names for the rules: a catalog table whether or not its name is quoted, and
 * never a table of another database.
 */
class PostgresNameRulesTest {

  private static final SqlDialect DIALECT = new PostgresDialect();

  private static Classification query(String sql, ObjectNode section) {
    ConnectionConfig cfg = Fixtures.config("postgres", Env.DEV, "db.dev.internal", 5432, "app", "app_ro", null, null);
    return SqlRules.query(SqlClassifier.analyze(sql, DIALECT), SqlRules.SqlPolicy.of(Fixtures.policy(Env.DEV, section),
        cfg, DIALECT));
  }

  private static ObjectNode onlyPublic() {
    ObjectNode section = JsonNodeFactory.instance.objectNode();
    section.putArray("allowlist").add("public.*");
    return section;
  }

  @Test
  void aCatalogTableIsTheCatalogsInQuotesToo() {
    assertThat(query("SELECT * FROM orders", onlyPublic()).kind()).isEqualTo(Classification.Kind.READ);
    for (String sql : new String[] {"SELECT rolname FROM pg_roles", "SELECT rolname FROM \"pg_roles\"",
        "SELECT * FROM public.orders o JOIN \"pg_class\" a ON true"}) {
      Classification c = query(sql, onlyPublic());
      assertThat(c.kind()).as(sql).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).as(sql).isEqualTo("dev.sql.table-not-allowed");
    }
  }

  @Test
  void aTableNameStaysInTheConnectionsDatabase() {
    // With an allowlist: the schema and table would pass it, the database in front names another one.
    Classification listed = query("SELECT * FROM other_db.public.orders", onlyPublic());
    assertThat(listed.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(listed.reason()).contains("must stay in the database of the call");
    // The call's own database in front is the same table as without it.
    assertThat(query("SELECT * FROM app.public.orders", onlyPublic()).kind()).isEqualTo(Classification.Kind.READ);
    // Without one too: the connection is for one database.
    Classification open = query("SELECT * FROM orders o JOIN other_db.public.customers c ON c.id = o.customer_id",
        null);
    assertThat(open.kind()).isEqualTo(Classification.Kind.DENY);
    assertThat(open.ruleId()).isEqualTo("dev.sql.table-not-allowed");
    assertThat(query("SELECT * FROM public.orders", null).kind()).isEqualTo(Classification.Kind.READ);
  }
}
