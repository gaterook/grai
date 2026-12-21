import io.github.spannm.jackcess.ColumnBuilder;
import io.github.spannm.jackcess.DataType;
import io.github.spannm.jackcess.Database;
import io.github.spannm.jackcess.DatabaseBuilder;
import io.github.spannm.jackcess.TableBuilder;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.sql.DriverManager;
import org.h2.tools.Server;

// The setup process only creates disposable targets. The Go test connects
// through the separately downloaded and sandboxed GRAI workers.
public class JdbcFixtures {
  public static void main(String[] args) throws Exception {
    if (args[0].equals("duckdb")) {
      // The shaded module carries the driver without JDBC service metadata.
      Class.forName("org.duckdb.DuckDBDriver");
      try (var db = DriverManager.getConnection("jdbc:duckdb:" + args[1]);
           var statement = db.createStatement()) {
        statement.execute("CREATE TABLE NOTES (ID INT PRIMARY KEY, BODY VARCHAR(40))");
        statement.execute("INSERT INTO NOTES VALUES (1, 'seed')");
      }
      return;
    }
    if (args[0].equals("msaccess")) {
      try (var access = DatabaseBuilder.create(Database.FileFormat.V2010, new File(args[1]))) {
        var notes = new TableBuilder("NOTES")
            .addColumn(new ColumnBuilder("ID", DataType.LONG))
            .addColumn(new ColumnBuilder("BODY", DataType.TEXT).withLength(40))
            .withPrimaryKey("ID").toTable(access);
        notes.addRow(1, "seed");
      }
      return;
    }
    if (!args[0].equals("h2")) {
      throw new IllegalArgumentException(args[0]);
    }
    var input = new BufferedReader(new InputStreamReader(System.in));
    String password = input.readLine();
    System.setProperty("h2.bindAddress", "127.0.0.1");
    try (var db = DriverManager.getConnection("jdbc:h2:mem:shop", "sa", password);
         var statement = db.createStatement()) {
      statement.execute("CREATE TABLE NOTES (ID INT PRIMARY KEY, BODY VARCHAR(40))");
      statement.execute("INSERT INTO NOTES VALUES (1, 'seed')");
      Server server = Server.createTcpServer("-tcpPort", "0", "-ifExists").start();
      try {
        System.out.println(server.getPort());
        System.out.flush();
        input.readLine(); // The parent closes the pipe when the H2 checks finish.
      } finally {
        server.stop();
      }
    }
  }
}
