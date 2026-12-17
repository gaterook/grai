package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectorException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** What the file scripts print, as GateRook reads it: records, stat lines, exit statuses and their words. */
class RemoteFilesTest {

  @TempDir Path temp;

  @Test
  void statLinesOfGnuBusyBoxAndBsdAreRead() {
    RemoteFiles.Stat gnu = RemoteFiles.fileStat("75:381257:8:81a4:1:1000:1000:1795340794|2026-11-22 09:46:34.778133003"
        + " +0000|2026-11-22 09:46:34.778133003 +0000|ubuntu|ubuntu");
    RemoteFiles.Stat bsd = RemoteFiles.fileStat("16777234:349776301:8:81a4:1:501:0:1795340782|1795340782.831987823|"
        + "1795340782.831987823|vadim|wheel");
    RemoteFiles.Stat busybox = RemoteFiles.listStat("81a4:8:1795340800:1000:1000:1|UNKNOWN|UNKNOWN");

    assertThat(gnu.size()).isEqualTo(8);
    assertThat(gnu.permissions()).isEqualTo("-rw-r--r--");
    assertThat(gnu.owner()).isEqualTo("ubuntu");
    assertThat(gnu.identity()).isEqualTo("75:381257:8:81a4:1000:1000|2026-11-22 09:46:34.778133003 +0000|"
        + "2026-11-22 09:46:34.778133003 +0000");
    assertThat(bsd.group()).isEqualTo("wheel");
    assertThat(bsd.modified()).isEqualTo("2026-11-22T09:46:22Z");
    assertThat(busybox.owner()).as("a uid without a name").isEqualTo("1000");
    assertThat(RemoteFiles.listStat("-")).isNull();
    assertThat(RemoteFiles.fileStat("garbage")).isNull();
  }

  @Test
  void permissionsReadAsLsShowsThem() {
    assertThat(RemoteFiles.Stat.permissions(0104755)).isEqualTo("-rwsr-xr-x");
    assertThat(RemoteFiles.Stat.permissions(0102644)).isEqualTo("-rw-r-Sr--");
    assertThat(RemoteFiles.Stat.permissions(0041777)).isEqualTo("drwxrwxrwt");
    assertThat(RemoteFiles.Stat.permissions(0120777)).isEqualTo("lrwxrwxrwx");
    assertThat(RemoteFiles.Stat.type(0010644)).isEqualTo("fifo");
    assertThat(new RemoteFiles.Stat(0, 0104755, 1, 0, 0, 0, "root", "root", null).octal()).isEqualTo("4755");
  }

  @Test
  void aRecordCutByTheOutputLimitIsDropped() {
    byte[] out = "E\u0000420:1:0:0:0:1|root|root\u0000a\u0000\u0000E\u000081a4:2:0:0:0:1|root|root\u0000b"
        .getBytes(StandardCharsets.UTF_8);

    RemoteFiles.Listing l = RemoteFiles.parseListing(out, "GATEROOK_MORE:max\n".getBytes(StandardCharsets.UTF_8),
        true);

    assertThat(l.entries()).extracting(RemoteFiles.Entry::path).containsExactly("a");
    assertThat(l.stoppedAt()).isEqualTo("max");
    assertThat(l.cut()).isTrue();
  }

  @Test
  void exitStatusesSayWhatHappened() {
    ConnectorException link = RemoteFiles.failure("/srv/current/app.conf", 41, "releases/7\n".getBytes(
        StandardCharsets.UTF_8), "GATEROOK_LINK:/srv/current\n", "deploy", false);
    ConnectorException changed = RemoteFiles.failure("/etc/app.conf", 51, new byte[0], "", "deploy", true);
    ConnectorException exists = RemoteFiles.failure("/etc/app.conf", 48, new byte[0], "", "deploy", true);
    ConnectorException other = RemoteFiles.failure("/etc/app.conf", 127, new byte[0], "", "deploy", true);

    assertThat(link.getMessage()).isEqualTo("/srv/current is a symbolic link to releases/7. The file tools follow no "
        + "links: use /srv/releases/7/app.conf, the path it leads to.");
    assertThat(link.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
    assertThat(changed.kind()).isEqualTo(ConnectorException.Kind.DENIED);
    assertThat(changed.getMessage()).contains("changed after the approval").contains("Not written.");
    assertThat(exists.getMessage()).contains("mode create never replaces a file");
    assertThat(other.getMessage()).contains("exit status 127").contains("mktemp");
    assertThat(RemoteFiles.resolve("/srv/link", "/etc/real", "/srv/link/a/b")).isEqualTo("/etc/real/a/b");
    assertThat(RemoteFiles.resolve("/srv/link", "../x", "/srv/link")).isEqualTo("/x");
    assertThat(RemoteFiles.resolve("", "x", "/srv")).isNull();
  }

  @Test
  @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Runs the POSIX commands of the file tools locally")
  void namesWithNewlinesAndQuotesArriveWholeAndAreShownEscaped() throws Exception {
    Path dir = temp.toRealPath();
    Files.writeString(dir.resolve("two\nlines.conf"), "x");
    Files.writeString(dir.resolve("it's $(id) `id`.conf"), "y");
    LocalHost host = new LocalHost();

    SshExec.Result r = host.run(RemoteFiles.listCommand(dir.toString(), 1, null, 100), null, 1 << 20, 1 << 14);
    RemoteFiles.Listing l = RemoteFiles.parseListing(r.stdout(), r.stderr(), false);

    assertThat(r.exitStatus()).isZero();
    assertThat(l.entries()).extracting(RemoteFiles.Entry::path).containsExactlyInAnyOrder("two\nlines.conf",
        "it's $(id) `id`.conf");
    var cfg = TestConfigs.connection("c1", "dev-vm", com.gaterook.connector.api.Env.DEV, 1,
        TestConfigs.password(1, null));
    var answer = FileTools.execute(new com.gaterook.connector.api.ToolCall("tc", FileTools.LIST, "dev-vm",
            tools.jackson.databind.node.JsonNodeFactory.instance.objectNode().put("path", dir.toString()), null),
        cfg, SshSettings.of(cfg), TestCtx.read(), host);
    assertThat(answer.structuredContent().path("entries").toString()).contains("\"name\":\"two\\\\nlines.conf\","
        + "\"escaped\":true");
    assertThat(answer.content().get(0).text().lines()).as("a name can't start a line of its own")
        .noneMatch(line -> line.startsWith("lines.conf"));
  }
}
