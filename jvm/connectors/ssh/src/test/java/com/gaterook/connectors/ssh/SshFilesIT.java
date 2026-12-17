package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The file tools through a real SSH session (docs/ssh.md, "Files"): an in-process SSH server that runs the commands
 * with {@code /bin/sh}, on this computer's files. The login shell is asked first, every value arrives quoted, a
 * refused path sends nothing, and a write is the approved diff and nothing else.
 */
class SshFilesIT {

  @TempDir Path temp;
  private Path dir;
  private TestSshd sshd;
  private SshConnector connector;
  private ConnectionConfig cfg;

  @BeforeEach
  void start() throws Exception {
    dir = temp.toRealPath();
    sshd = TestSshd.start();
    connector = new SshConnector();
    cfg = TestConfigs.connection("c1", "dev-vm", Env.DEV, 1, TestConfigs.password(sshd.port(), sshd.hostKeyLine()));
  }

  @AfterEach
  void stop() throws Exception {
    connector.close();
    sshd.close();
  }

  private static TestSecrets password() {
    return new TestSecrets().with("/credentials/password", TestSshd.PASSWORD);
  }

  private static ToolCall call(String tool, ObjectNode args) {
    return new ToolCall("tc_f", tool, "dev-vm", args, null);
  }

  private static ObjectNode args(String path) {
    return JsonNodeFactory.instance.objectNode().put("path", path);
  }

  @Test
  void aFolderIsListedAndAFileReadOverSsh() throws Exception {
    Files.writeString(dir.resolve("nginx.conf"), "worker_processes 2;\n");
    Files.createDirectories(dir.resolve("conf.d"));
    Files.writeString(dir.resolve("conf.d/site.conf"), "server {}\n");

    JsonNode list = connector.execute(call(FileTools.LIST, args(dir.toString()).put("depth", 2)), cfg, password(),
        TestCtx.read()).structuredContent();
    ToolCall read = call(FileTools.READ, args(dir + "/nginx.conf").put("note", "check workers"));
    PreparedAction approval = connector.prepare(read, cfg, password(), TestCtx.read());
    ToolResult text = connector.execute(read, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        approval.preview().payload()));

    assertThat(list.path("entries")).extracting(e -> e.path("name").asString())
        .containsExactly("conf.d", "conf.d/site.conf", "nginx.conf");
    assertThat(text.structuredContent().path("text").asString()).isEqualTo("worker_processes 2;\n");
    assertThat(text.content().get(0).text()).contains("worker_processes 2;");
    assertThat(sshd.commands.getFirst()).isEqualTo(LoginShell.QUESTION);
    assertThat(sshd.commands).filteredOn(c -> !c.equals(LoginShell.QUESTION)).allSatisfy(c ->
        assertThat(c).startsWith("sh -c 'LC_ALL=C; export LC_ALL"));
  }

  @Test
  void anApprovedWriteIsTheDiffThatWasApproved() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "port=80\n");
    Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));
    ToolCall write = call(FileTools.WRITE, args(f.toString()).put("content", "port=8080\n").put("mode", "replace")
        .put("note", "move to 8080"));

    PreparedAction p = connector.prepare(write, cfg, password(), TestCtx.read());
    int sessions = sshd.sessions.get();
    ToolResult r = connector.execute(write, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()));

    assertThat(p.preview().text()).contains("-port=80\n+port=8080\n");
    assertThat(Files.readString(f)).isEqualTo("port=8080\n");
    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(f))).isEqualTo("rw-r-----");
    assertThat(r.structuredContent().path("mode").asString()).isEqualTo("replace");
    assertThat(sshd.sessions.get()).as("the write has a session of its own").isEqualTo(sessions + 1);
    assertThat(sshd.commands).contains(p.preview().payload().path("wire").asString());
    try (var files = Files.list(dir)) {
      assertThat(files.map(x -> x.getFileName().toString())).containsExactly("app.conf");
    }
  }

  @Test
  void aFileChangedAfterTheApprovalIsLeftAsItIs() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "a\n");
    ToolCall write = call(FileTools.WRITE, args(f.toString()).put("content", "b\n").put("mode", "replace")
        .put("note", "n"));
    PreparedAction p = connector.prepare(write, cfg, password(), TestCtx.read());
    Files.writeString(f, "someone else's\n");

    assertThatThrownBy(() -> connector.execute(write, cfg, password(), TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState())))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED))
        .hasMessageContaining("changed after the approval");
    assertThat(Files.readString(f)).isEqualTo("someone else's\n");
  }

  @Test
  void refusedPathsSendNothingToTheHost() throws Exception {
    PolicyView policy = new PolicyView(Env.DEV, "dev.ssh", null, TestCtx.devLimits());
    for (String path : new String[] {dir + "/.env", "relative/path", dir + "/id_rsa"}) {
      Classification c = connector.classify(call(FileTools.READ, args(path)), cfg, policy);
      assertThat(c.kind()).as(path).isEqualTo(Classification.Kind.DENY);
    }
    assertThat(sshd.commands).isEmpty();
    assertThat(sshd.sessions.get()).isZero();
  }

  @Test
  void aLoginShellThatIsNotPosixGetsNoQuotedPath() throws Exception {
    sshd.loginShell = "/usr/bin/fish";

    assertThatThrownBy(() -> connector.execute(call(FileTools.LIST, args(dir.toString())), cfg, password(),
        TestCtx.read()))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED))
        .hasMessageContaining("is fish, not a POSIX shell");
    assertThat(sshd.commands).containsExactly(LoginShell.QUESTION);
  }

  @Test
  void aSymbolicLinkIsNotFollowed() throws Exception {
    Files.writeString(dir.resolve("real.conf"), "x\n");
    Path link = Files.createSymbolicLink(dir.resolve("link.conf"), Path.of("real.conf"));

    assertThatThrownBy(() -> connector.execute(call(FileTools.READ, args(link.toString())), cfg, password(),
        TestCtx.approved(TestCtx.devLimits(), "ap_1", connector.describeAction(call(FileTools.READ,
            args(link.toString())), cfg).payload())))
        .hasMessageContaining("is a symbolic link to real.conf").hasMessageContaining("use " + dir + "/real.conf");
  }
}
