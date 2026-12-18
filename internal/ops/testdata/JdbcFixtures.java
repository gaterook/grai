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
    var input = new BufferedReader(new InputStreamReader(System.in));
    String password = input.readLine();
    try (var access = DatabaseBuilder.create(Database.FileFormat.V2010, new File(args[0]))) {
      var notes = new TableBuilder("NOTES")
          .addColumn(new ColumnBuilder("ID", DataType.LONG))
          .addColumn(new ColumnBuilder("BODY", DataType.TEXT).withLength(40))
          .withPrimaryKey("ID").toTable(access);
      notes.addRow(1, "seed");
    }

    System.setProperty("h2.bindAddress", "127.0.0.1");
    try (var db = DriverManager.getConnection("jdbc:h2:mem:shop", "sa", password);
         var statement = db.createStatement()) {
      statement.execute("CREATE TABLE NOTES (ID INT PRIMARY KEY, BODY VARCHAR(40))");
      statement.execute("INSERT INTO NOTES VALUES (1, 'seed')");
      Server server = Server.createTcpServer("-tcpPort", "0", "-ifExists").start();
      try {
        System.out.println(server.getPort());
        System.out.flush();
        input.readLine(); // The parent closes the pipe when both checks finish.
      } finally {
        server.stop();
      }
    }
  }
}
