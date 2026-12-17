package com.gaterook.connectors.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The file tools with this computer as their host ({@link LocalHost}): what classify refuses without I/O, the exact
 * commands, the diff and the pinned SHA-256 of a write, that only an approved write runs and only while the file is
 * unchanged, and that a lost answer is an unknown outcome.
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "Runs the POSIX commands of the file tools locally")
class FileToolsTest {

  @TempDir Path temp;
  private Path dir;
  private ConnectionConfig cfg;
  private SshSettings settings;
  private LocalHost host;

  @BeforeEach
  void setUp() throws Exception {
    dir = temp.toRealPath();
    cfg = TestConfigs.connection("c1", "dev-vm", Env.DEV, 1, TestConfigs.password(1, null));
    settings = SshSettings.of(cfg);
    host = new LocalHost();
  }

  private static ToolCall call(String tool, String json) {
    return new ToolCall("tc_f", tool, "dev-vm", (ObjectNode) TestConfigs.json(json), null);
  }

  private static ToolCall call(String tool, ObjectNode args) {
    return new ToolCall("tc_f", tool, "dev-vm", args, null);
  }

  private static ObjectNode args() {
    return JsonNodeFactory.instance.objectNode();
  }

  private static PolicyView policy(String section) {
    return new PolicyView(Env.DEV, "dev.ssh", section == null ? null : TestConfigs.json(section), TestCtx.devLimits());
  }

  private ObjectNode write(Path file, String content, String mode) {
    return args().put("path", file.toString()).put("content", content).put("mode", mode).put("note", "fix");
  }

  // ── Classify ────────────────────────────────────────────────────────────────────────────────────────────────

  @ParameterizedTest
  @ValueSource(strings = {FileTools.LIST, FileTools.READ, FileTools.WRITE})
  void relativePathsAndControlCharactersAreDeniedWithoutIo(String tool) {
    for (String path : new String[] {"etc/hosts", "/etc/ho\nsts", "/etc/‮hosts"}) {
      ObjectNode a = args().put("path", path).put("content", "x").put("mode", "create").put("note", "n");
      Classification c = FileTools.classify(call(tool, a), cfg, settings, policy(null));
      assertThat(c.kind()).as(tool + " " + path).isEqualTo(Classification.Kind.DENY);
      assertThat(c.ruleId()).isEqualTo("dev.ssh.path-invalid");
    }
    assertThat(host.commands).isEmpty();
  }

  @Test
  void filesNamedLikeCredentialsAreDeniedBeforeAnythingIsRead() {
    for (String path : new String[] {"/home/deploy/.ssh/id_ed25519", "/srv/app/.env", "/etc/shadow",
        "/srv/infra/terraform.tfstate", "/home/deploy/.kube/config", "/srv/../home/deploy/.aws/credentials"}) {
      Classification read = FileTools.classify(call(FileTools.READ, args().put("path", path)), cfg, settings,
          policy(null));
      assertThat(read.ruleId()).as(path).isEqualTo("dev.ssh.credential-file");
      assertThat(read.reason()).contains("named like a file that holds").contains("doesn't read it");
      Classification written = FileTools.classify(call(FileTools.WRITE, write(Path.of(path), "x", "replace")), cfg,
          settings, policy(null));
      assertThat(written.ruleId()).as(path).isEqualTo("dev.ssh.credential-file");
    }
    assertThat(FileTools.classify(call(FileTools.WRITE, write(Path.of("/home/u/.ssh/authorized_keys"), "ssh-ed25519 "
        + "AAAA", "replace")), cfg, settings, policy(null)).ruleId()).isEqualTo("dev.ssh.credential-file");
    assertThat(FileTools.classify(call(FileTools.READ, args().put("path", "/proc/self/environ")), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.path-invalid");
    assertThat(FileTools.classify(call(FileTools.LIST, args().put("path", "/home/deploy/.ssh")), cfg, settings,
        policy(null)).kind()).as("a folder's names are listed, its keys never read").isEqualTo(Classification.Kind.READ);
    assertThat(host.commands).isEmpty();
  }

  @Test
  void readsAreReadsAndAWriteIsAMutationThatTheExecPolicyGoverns() {
    Path f = dir.resolve("app.conf");
    assertThat(FileTools.classify(call(FileTools.READ, args().put("path", f.toString())), cfg, settings,
        policy("{\"allowExec\":false}")).kind()).as("reads stay available").isEqualTo(Classification.Kind.READ);
    assertThat(FileTools.classify(call(FileTools.LIST, args().put("path", dir.toString()).put("depth", 2)), cfg,
        settings, policy(null)).kind()).isEqualTo(Classification.Kind.READ);

    Classification ok = FileTools.classify(call(FileTools.WRITE, write(f, "x\n", "create")), cfg, settings,
        policy(null));
    Classification off = FileTools.classify(call(FileTools.WRITE, write(f, "x\n", "create")), cfg, settings,
        policy("{\"allowExec\":false}"));
    ConnectionConfig runbooks = TestConfigs.connection("c1", "dev-vm", Env.DEV, 2,
        TestConfigs.with(TestConfigs.password(1, null), c -> c.put("runbooksOnly", true)));
    Classification only;
    try {
      only = FileTools.classify(call(FileTools.WRITE, write(f, "x\n", "create")), runbooks, SshSettings.of(runbooks),
          policy(null));
    } catch (ConnectorException e) {
      throw new AssertionError(e);
    }

    assertThat(ok.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(ok.reason()).isEqualTo("Creates " + f + " on dev-vm.");
    assertThat(off.ruleId()).isEqualTo("dev.ssh.exec-not-allowed");
    assertThat(off.reason()).contains("ssh_write_file changes the host as freely as one");
    assertThat(only.ruleId()).isEqualTo("dev.ssh.runbooks-only");
  }

  @Test
  void argumentsOutsideTheirRangeAreDenied() {
    String p = dir.resolve("x").toString();
    assertThat(FileTools.classify(call(FileTools.LIST, args().put("path", p).put("depth", 3)), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(FileTools.classify(call(FileTools.LIST, args().put("path", p).put("pattern", "a/b")), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(FileTools.classify(call(FileTools.READ, args().put("path", p).put("maxBytes", 262_145)), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "x", "overwrite")), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.argument-invalid");
    assertThat(FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "bell\u0007", "create")), cfg, settings,
        policy(null)).ruleId()).isEqualTo("dev.ssh.content-invalid");
    assertThat(FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "tab\tcr\r\nok", "create")), cfg, settings,
        policy(null)).kind()).isEqualTo(Classification.Kind.MUTATION);
  }

  @Test
  void contentIsHeldToOneMebibyteAndTheCallsRequestSize() {
    String p = dir.resolve("big").toString();
    Limits small = new Limits(1000, 1000, 512 * 1024, 1000, 256 * 1024, 64 * 1024, 8192, Duration.ofSeconds(5),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);
    PolicyView limited = new PolicyView(Env.DEV, "dev.ssh", null, small);

    Classification tooLarge = FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "x".repeat(1001),
        "create")), cfg, settings, limited);
    Classification fits = FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "x".repeat(1000), "create")),
        cfg, settings, limited);
    Classification mebibyte = FileTools.classify(call(FileTools.WRITE, write(Path.of(p), "é".repeat(524_289),
        "create")), cfg, settings, new PolicyView(Env.DEV, "dev.ssh", null, null));

    assertThat(tooLarge.ruleId()).isEqualTo("dev.ssh.content-too-large");
    assertThat(tooLarge.reason()).contains("1,001 bytes").contains("1,000 bytes");
    assertThat(fits.kind()).isEqualTo(Classification.Kind.MUTATION);
    assertThat(mebibyte.ruleId()).as("1 MiB + 2 bytes of UTF-8").isEqualTo("dev.ssh.content-too-large");
  }

  // ── The exact action ────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aReadInApprovalShowsItsExactCommandAndRunsItsStoredArguments() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "a=1\n");
    ActionPreview p = FileTools.describe(call(FileTools.READ, args().put("path", f.toString()).put("maxBytes", 100)
        .put("note", "debug")), cfg, settings);

    assertThat(p.kind()).isEqualTo(ActionPreview.Kind.COMMAND);
    assertThat(p.text()).isEqualTo(RemoteFiles.readCommand(f.toString(), 0, 100))
        .startsWith("sh -c 'LC_ALL=C; export LC_ALL").endsWith("' gaterook-read '" + f + "' '0' '100'");
    assertThat(p.payload().path("arguments").path("path").asString()).isEqualTo(f.toString());

    // After approval the stored arguments run, not the call's.
    ToolResult r = FileTools.execute(call(FileTools.READ, args().put("path", "/etc/hosts")), cfg, settings,
        TestCtx.approved(TestCtx.devLimits(), "ap_1", p.payload()), host);
    assertThat(r.structuredContent().path("path").asString()).isEqualTo(f.toString());
    assertThat(r.structuredContent().path("text").asString()).isEqualTo("a=1\n");
  }

  @Test
  void theCommandsQuoteEveryValueAsOneWord() {
    String wire = RemoteFiles.listCommand("/srv/it's $(id)", 2, "*.conf", 100);
    assertThat(wire).endsWith(" gaterook-ls '/srv/it'\"'\"'s $(id)' '2' '*.conf' '100'");
    assertThat(RemoteFiles.writeCommand("/srv/a b", null, 12, "ab".repeat(32)))
        .endsWith(" gaterook-write '/srv/a b' '-' '12' '" + "ab".repeat(32) + "'");
    assertThat(RemoteFiles.readCommand("/srv/x", 5, 10)).endsWith(" gaterook-read '/srv/x' '5' '10'");
  }

  // ── Read and list ───────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aReadContinuesWithNextOffsetAndNeverCutsACharacter() throws Exception {
    Path f = Files.writeString(dir.resolve("utf8.txt"), "ab日本語cd");
    Limits limits = TestCtx.devLimits();

    // maxBytes 1,024 is the least a read asks for: to see a cut, the file must be longer.
    String text = "x".repeat(1023) + "日本" + "tail";
    Files.writeString(f, text);
    ToolResult first = FileTools.execute(call(FileTools.READ, args().put("path", f.toString()).put("maxBytes", 1024)),
        cfg, settings, TestCtx.of(limits), host);
    JsonNode s = first.structuredContent();

    assertThat(s.path("bytes").asInt()).as("the 3 bytes of 日 don't fit after 1,023 bytes").isEqualTo(1023);
    assertThat(s.path("truncated").asBoolean()).isTrue();
    assertThat(s.path("nextOffset").asLong()).isEqualTo(1023);
    ToolResult rest = FileTools.execute(call(FileTools.READ, args().put("path", f.toString()).put("offset", 1023)),
        cfg, settings, TestCtx.of(limits), host);
    assertThat(rest.structuredContent().path("text").asString()).isEqualTo("日本tail");
    assertThat(rest.structuredContent().path("nextOffset").isNull()).isTrue();
    assertThat(first.content().get(0).text()).startsWith(f + " on dev-vm · bytes 0–1022 of "
        + Files.size(f) + " (more: offset 1023)");
  }

  @Test
  void maxBytesIsLoweredToFitTheResponse() throws Exception {
    Path f = Files.writeString(dir.resolve("big.txt"), "y".repeat(100_000));
    Limits small = new Limits(1000, 1000, 32 * 1024, 64 * 1024, 256 * 1024, 64 * 1024, 8192, Duration.ofSeconds(5),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);

    JsonNode s = FileTools.execute(call(FileTools.READ, args().put("path", f.toString()).put("maxBytes", 65_536)),
        cfg, settings, TestCtx.of(small), host).structuredContent();

    assertThat(s.path("bytes").asInt()).isEqualTo((32 * 1024 - 2048) / 3);
    assertThat(s.path("notes").toString()).contains("maxBytes was lowered");
  }

  @Test
  void binaryFilesAreRefusedWithTheirSizeAndType() throws Exception {
    byte[] gzip = {0x1f, (byte) 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 0, 0};
    Path f = Files.write(dir.resolve("data.bin"), gzip);
    Path nul = Files.write(dir.resolve("nul.txt"), "a\u0000b".getBytes(StandardCharsets.UTF_8));

    assertThatThrownBy(() -> FileTools.execute(call(FileTools.READ, args().put("path", f.toString())), cfg, settings,
        TestCtx.read(), host)).hasMessage(f + " isn't a text file: gzip data, 15 bytes. ssh_read_file reads UTF-8 "
            + "text only.");
    assertThatThrownBy(() -> FileTools.execute(call(FileTools.READ, args().put("path", nul.toString())), cfg,
        settings, TestCtx.read(), host)).hasMessageContaining("binary data with NUL bytes, 3 bytes");
  }

  @Test
  void noSymbolicLinkIsFollowedAndTheLinkSaysWhereItLeads() throws Exception {
    Path real = Files.createDirectories(dir.resolve("releases/r1"));
    Files.writeString(real.resolve("app.conf"), "real\n");
    Path current = Files.createSymbolicLink(dir.resolve("current"), Path.of("releases/r1"));

    assertThatThrownBy(() -> FileTools.execute(call(FileTools.READ, args().put("path", current + "/app.conf")), cfg,
        settings, TestCtx.read(), host))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.BAD_INPUT))
        .hasMessage(current + " is a symbolic link to releases/r1. The file tools follow no links: use "
            + real.resolve("app.conf") + ", the path it leads to.");
  }

  @Test
  void aListingShowsTypesPermissionsOwnersAndLinkTargets() throws Exception {
    Files.writeString(dir.resolve("a.conf"), "a");
    Files.createDirectories(dir.resolve("sub"));
    Files.writeString(dir.resolve("sub/b.conf"), "bb");
    Files.writeString(dir.resolve("sub/skip.txt"), "x");
    Files.createSymbolicLink(dir.resolve("link.conf"), Path.of("a.conf"));
    Files.setPosixFilePermissions(dir.resolve("a.conf"), PosixFilePermissions.fromString("rw-r-----"));

    JsonNode one = FileTools.execute(call(FileTools.LIST, args().put("path", dir.toString())), cfg, settings,
        TestCtx.read(), host).structuredContent();
    JsonNode two = FileTools.execute(call(FileTools.LIST, args().put("path", dir + "/./sub/..").put("depth", 2)
        .put("pattern", "*.conf")), cfg, settings, TestCtx.read(), host).structuredContent();

    assertThat(one.path("path").asString()).isEqualTo(dir.toString());
    assertThat(one.path("entries")).extracting(e -> e.path("name").asString())
        .containsExactly("a.conf", "link.conf", "sub");
    JsonNode a = one.path("entries").get(0);
    assertThat(a.path("type").asString()).isEqualTo("file");
    assertThat(a.path("size").asLong()).isEqualTo(1);
    assertThat(a.path("permissions").asString()).isEqualTo("-rw-r-----");
    assertThat(a.path("mode").asString()).isEqualTo("0640");
    assertThat(a.path("owner").asString()).isEqualTo(System.getProperty("user.name"));
    assertThat(a.path("modified").asString()).endsWith("Z");
    assertThat(one.path("entries").get(1).path("type").asString()).isEqualTo("symlink");
    assertThat(one.path("entries").get(1).path("target").asString()).isEqualTo("a.conf");
    assertThat(one.path("entries").get(2).path("type").asString()).isEqualTo("directory");
    assertThat(two.path("path").asString()).as("/./sub/.. resolved as text").isEqualTo(dir.toString());
    assertThat(two.path("entries")).extracting(e -> e.path("name").asString())
        .containsExactly("a.conf", "link.conf", "sub/b.conf");
    assertThat(two.path("truncated").asBoolean()).isFalse();
  }

  @Test
  void aListingStopsAtTheRowLimitAndSaysSo() throws Exception {
    for (int i = 0; i < 12; i++) {
      Files.writeString(dir.resolve("f" + i), "");
    }
    Limits rows = new Limits(5, 1000, 512 * 1024, 64 * 1024, 256 * 1024, 64 * 1024, 8192, Duration.ofSeconds(5),
        Duration.ofSeconds(30), Duration.ofSeconds(10), null);

    ToolResult r = FileTools.execute(call(FileTools.LIST, args().put("path", dir.toString())), cfg, settings,
        TestCtx.of(rows), host);

    assertThat(r.structuredContent().path("entries")).hasSize(5);
    assertThat(r.structuredContent().path("truncatedReason").asString()).isEqualTo("row_limit");
    assertThat(r.truncated()).isTrue();
    assertThat(host.commands.getFirst()).endsWith("'' '5'");
  }

  @Test
  void aMissingFolderOrFileSaysSo() {
    assertThatThrownBy(() -> FileTools.execute(call(FileTools.LIST, args().put("path", dir + "/nope")), cfg,
        settings, TestCtx.read(), host)).hasMessage(dir + "/nope doesn't exist.");
    assertThatThrownBy(() -> FileTools.execute(call(FileTools.READ, args().put("path", dir.toString())), cfg,
        settings, TestCtx.read(), host)).hasMessageContaining("isn't a regular file");
  }

  // ── Write ───────────────────────────────────────────────────────────────────────────────────────────────────

  @Test
  void prepareShowsTheDiffAndPinsTheFilesSha256() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "port=80\nhost=a\n");
    Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));
    ToolCall c = call(FileTools.WRITE, write(f, "port=8080\nhost=a\n", "replace"));

    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    ActionPreview v = p.preview();
    assertThat(v.kind()).as("the agent never reads the old file through the approval").isEqualTo(
        ActionPreview.Kind.DIFF);
    assertThat(v.text()).isEqualTo("--- " + f + " (now)\n+++ " + f + " (after the write)\n@@ -1,2 +1,2 @@\n"
        + "-port=80\n+port=8080\n host=a\n");
    String before = FileTools.sha256("port=80\nhost=a\n".getBytes(StandardCharsets.UTF_8));
    String after = FileTools.sha256("port=8080\nhost=a\n".getBytes(StandardCharsets.UTF_8));
    assertThat(p.preparedState().path("sha256").asString()).isEqualTo(before);
    assertThat(v.payload().path("sha256Before").asString()).isEqualTo(before);
    assertThat(v.payload().path("sha256").asString()).isEqualTo(after);
    assertThat(v.payload().path("wire").asString()).isEqualTo(RemoteFiles.writeCommand(f.toString(), before, 17,
        after));
    assertThat(v.fields()).contains(new ActionPreview.Field("Command", v.payload().path("wire").asString()));
    assertThat(v.impact().toString()).contains("-rw-r-----").contains("the same mode 0640");
    assertThat(host.commands).hasSize(1).allSatisfy(w -> assertThat(w).contains("gaterook-read"));
  }

  @Test
  void aNewFileIsShownWhole() throws Exception {
    Path f = dir.resolve("new.conf");

    PreparedAction p = FileTools.prepare(call(FileTools.WRITE, write(f, "a\nb\n", "create")), cfg, settings,
        TestCtx.read(), host);

    assertThat(p.preview().text()).isEqualTo("--- /dev/null\n+++ " + f + " (after the write)\n@@ -0,0 +1,2 @@\n+a\n+b\n");
    assertThat(p.preparedState().path("sha256").isNull()).isTrue();
    assertThat(p.preview().payload().path("wire").asString()).contains(" '-' '4' ");
  }

  @Test
  void prepareRejectsWhatCantSucceed() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "x\n");
    Path bin = Files.write(dir.resolve("data.bin"), new byte[] {0, 1, 2});

    assertThat(FileTools.prepare(call(FileTools.WRITE, write(f, "y\n", "create")), cfg, settings, TestCtx.read(), host)
        .message()).isEqualTo(f + " exists: mode create never replaces a file. Use mode replace to change it.");
    assertThat(FileTools.prepare(call(FileTools.WRITE, write(dir.resolve("none"), "y\n", "replace")), cfg, settings,
        TestCtx.read(), host).message()).contains("doesn't exist: use mode create");
    assertThat(FileTools.prepare(call(FileTools.WRITE, write(bin, "y\n", "replace")), cfg, settings, TestCtx.read(),
        host).message()).as("nothing of the content before an approval").isEqualTo(bin + " isn't a UTF-8 text file: "
            + "ssh_write_file replaces text files only.");
    assertThat(FileTools.prepare(call(FileTools.WRITE, write(dir.resolve("no/such/dir/f"), "y\n", "create")), cfg,
        settings, TestCtx.read(), host).message()).contains("The folder of").contains("doesn't exist");
  }

  @Test
  void onlyHiddenCharactersWarnNotTheLinesOfAText() throws Exception {
    Path f = Files.writeString(dir.resolve("lines.conf"), "port=1\n");
    String hidden = "The new content has invisible or direction-changing characters.";

    assertThat(FileTools.prepare(call(FileTools.WRITE, write(f, "port=2\r\n\tmode=dev\n", "replace")), cfg, settings,
        TestCtx.read(), host).preview().warnings()).doesNotContain(hidden);
    assertThat(FileTools.prepare(call(FileTools.WRITE, write(f, "admin=‮eurt\n", "replace")), cfg, settings,
        TestCtx.read(), host).preview().warnings()).as("a direction override").contains(hidden);
    assertThat(FileTools.prepare(call(FileTools.WRITE, write(f, "to​ken=1\n", "replace")), cfg, settings,
        TestCtx.read(), host).preview().warnings()).as("a zero-width space").contains(hidden);
  }

  @Test
  void identicalContentStillGoesToThePersonSoTheAgentLearnsNothing() throws Exception {
    Path f = Files.writeString(dir.resolve("same.conf"), "same\n");

    PreparedAction p = FileTools.prepare(call(FileTools.WRITE, write(f, "same\n", "replace")), cfg, settings,
        TestCtx.read(), host);

    assertThat(p.outcome()).isEqualTo(PreparedAction.Outcome.APPROVAL);
    assertThat(p.preview().warnings()).contains("The new content is the same as the file's: nothing would change.");
  }

  @Test
  void anApprovedWriteReplacesAtomicallyKeepingTheMode() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "old\n");
    Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));
    ToolCall c = call(FileTools.WRITE, write(f, "new\n", "replace"));
    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);

    ToolResult r = FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), host);

    assertThat(Files.readString(f)).isEqualTo("new\n");
    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(f))).isEqualTo("rw-r-----");
    assertThat(r.structuredContent().path("sha256").asString()).isEqualTo(FileTools.sha256("new\n".getBytes(
        StandardCharsets.UTF_8)));
    assertThat(r.structuredContent().path("permissions").asString()).isEqualTo("-rw-r-----");
    assertThat(r.content().get(0).text()).startsWith("Replaced " + f + " on dev-vm (dev): 4 bytes");
    try (var files = Files.list(dir)) {
      assertThat(files.map(x -> x.getFileName().toString())).as("no temporary file is left").containsExactly(
          "app.conf");
    }
  }

  @Test
  void aWriteRunsOnlyAfterApprovalAndOnlyAsApproved() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "old\n");
    ToolCall c = call(FileTools.WRITE, write(f, "new\n", "replace"));
    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);
    int before = host.commands.size();

    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.read(), host))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED));
    ToolCall other = call(FileTools.WRITE, write(f, "evil\n", "replace"));
    assertThatThrownBy(() -> FileTools.execute(other, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), host)).hasMessage("The approved write doesn't match this call. "
            + "Not written.");
    ObjectNode forged = (ObjectNode) p.preview().payload().deepCopy();
    forged.put("wire", "sh -c 'rm -rf /' x");
    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1", forged,
        p.preparedState()), host)).hasMessageContaining("doesn't match");
    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload()), host)).hasMessageContaining("no SHA-256");
    assertThat(host.commands).hasSize(before);
    assertThat(Files.readString(f)).isEqualTo("old\n");
  }

  @Test
  void aFileChangedSinceTheApprovalIsNotWritten() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "old\n");
    ToolCall c = call(FileTools.WRITE, write(f, "new\n", "replace"));
    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);
    Files.writeString(f, "changed by someone\n");

    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), host))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.DENIED))
        .hasMessageContaining("changed after the approval").hasMessageContaining("Not written.");
    assertThat(Files.readString(f)).isEqualTo("changed by someone\n");
  }

  @Test
  void aCreatedFileThatAppearedSinceIsNotReplaced() throws Exception {
    Path f = dir.resolve("new.conf");
    ToolCall c = call(FileTools.WRITE, write(f, "mine\n", "create"));
    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);
    Files.writeString(f, "theirs\n");

    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), host)).hasMessageContaining("exists now");
    assertThat(Files.readString(f)).isEqualTo("theirs\n");
    try (var files = Files.list(dir)) {
      assertThat(files.map(x -> x.getFileName().toString())).containsExactly("new.conf");
    }
  }

  @Test
  void aWriteWhoseConnectionBrokeIsAnUnknownOutcome() throws Exception {
    Path f = Files.writeString(dir.resolve("app.conf"), "old\n");
    ToolCall c = call(FileTools.WRITE, write(f, "new\n", "replace"));
    PreparedAction p = FileTools.prepare(c, cfg, settings, TestCtx.read(), host);
    host.breakNext = true;

    assertThatThrownBy(() -> FileTools.execute(c, cfg, settings, TestCtx.approved(TestCtx.devLimits(), "ap_1",
        p.preview().payload(), p.preparedState()), host))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.kind())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN))
        .hasMessageContaining("may have been replaced");
  }
}
