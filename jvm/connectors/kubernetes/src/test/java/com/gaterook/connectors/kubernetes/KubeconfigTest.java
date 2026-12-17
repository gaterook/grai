package com.gaterook.connectors.kubernetes;

import static com.gaterook.connectors.kubernetes.K8sTestKit.ctx;
import static com.gaterook.connectors.kubernetes.K8sTestKit.secrets;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connectors.support.PersonOnly;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Kubeconfigs are read by our own mapper: one context, every credential tainted, the ways of signing in GateRook
 * doesn't run refused with a reason (report 08 §4, §6).
 */
class KubeconfigTest {

  private static final String CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

  @TempDir
  Path dir;

  private static String b64(String s) {
    return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
  }

  private static String kubeconfig(String user) {
    return """
        apiVersion: v1
        kind: Config
        current-context: dev
        clusters:
        - name: dev-cluster
          cluster:
            server: https://k8s.dev.internal:6443
            certificate-authority-data: %s
        - name: prod-cluster
          cluster:
            server: https://k8s.prod.internal:6443
        contexts:
        - name: dev
          context: {cluster: dev-cluster, user: dev-user, namespace: app-dev}
        - name: prod
          context: {cluster: prod-cluster, user: dev-user}
        users:
        - name: dev-user
          user:
        %s
        """.formatted(b64(CA), user.indent(4).stripTrailing());
  }

  @Test
  void aPastedKubeconfigResolvesOneContext() throws Exception {
    Kubeconfig kc = Kubeconfig.pasted(kubeconfig("token: cnry-kubeconfig-token"));

    Kubeconfig.Resolved dev = kc.resolve(null);
    Kubeconfig.Resolved prod = kc.resolve("prod");

    assertThat(kc.contexts()).containsExactly(new Kubeconfig.Context("dev", "https://k8s.dev.internal:6443"),
        new Kubeconfig.Context("prod", "https://k8s.prod.internal:6443"));
    assertThat(dev.context()).isEqualTo("dev");
    assertThat(dev.server().toString()).isEqualTo("https://k8s.dev.internal:6443");
    assertThat(dev.caPem()).isEqualTo(CA);
    assertThat(dev.token()).isEqualTo("cnry-kubeconfig-token");
    assertThat(prod.caPem()).isNull();
    assertThatThrownBy(() -> kc.resolve("stage")).hasMessageContaining("no context stage")
        .hasMessageContaining("dev, prod");
  }

  @Test
  void waysOfSigningInThatTheGatewayDoesNotRunAreRefused() {
    assertThatThrownBy(() -> Kubeconfig.pasted(kubeconfig("auth-provider: {name: oidc}")).resolve(null))
        .hasMessageContaining("auth provider oidc");
    assertThatThrownBy(() -> Kubeconfig.pasted(kubeconfig("username: a\npassword: cnry-b")).resolve(null))
        .hasMessageContaining("user name and password").hasMessageNotContaining("cnry-");
    assertThatThrownBy(() -> Kubeconfig.pasted(kubeconfig("token: t\nas: admin")).resolve(null))
        .hasMessageContaining("impersonates");
    assertThatThrownBy(() -> Kubeconfig.pasted(kubeconfig("client-certificate-data: " + b64("x"))).resolve(null))
        .hasMessageContaining("without its key");
  }

  @Test
  void aPastedKubeconfigCantNameFilesOnThisComputer() {
    assertThatThrownBy(() -> Kubeconfig.pasted(kubeconfig("tokenFile: /etc/passwd")).resolve(null))
        .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
            .contains("Paste the -data form").doesNotContain("root:"));
  }

  @Test
  void aKubeconfigFileMayNameFilesNextToIt() throws Exception {
    Files.writeString(dir.resolve("ca.crt"), CA);
    Files.writeString(dir.resolve("token"), "cnry-file-token\n");
    String text = kubeconfig("tokenFile: token").replace("certificate-authority-data: " + b64(CA),
        "certificate-authority: ca.crt");
    Path file = dir.resolve("config");
    Files.writeString(file, text);

    Kubeconfig.Resolved r = Kubeconfig.file(file).resolve("dev");

    assertThat(r.caPem()).isEqualTo(CA);
    assertThat(r.token()).isEqualTo("cnry-file-token");
    assertThatThrownBy(() -> Kubeconfig.file(dir.resolve("missing"))).hasMessageContaining("doesn't exist");
  }

  // ── which files a kubeconfig file may name ──────────────────────────────────────────────────────────────────

  /** {@code kube/config} with a CA file instead of the inline CA. */
  private Path withCaFile(Path kube, String caPath) throws Exception {
    return Files.writeString(kube.resolve("config"), kubeconfig("token: t").replace("certificate-authority-data: "
        + b64(CA), "certificate-authority: " + caPath));
  }

  @Test
  void aKubeconfigFileCantNameFilesElsewhereOnThisComputer() throws Exception {
    Path kube = Files.createDirectories(dir.resolve("kube"));
    Path home = Files.createDirectories(dir.resolve("home"));
    Path elsewhere = Files.createDirectories(dir.resolve("elsewhere"));
    Files.writeString(elsewhere.resolve("token"), "cnry-elsewhere-token\n");
    Files.writeString(elsewhere.resolve("ca.crt"), CA);
    Files.writeString(home.resolve("token"), "cnry-home-token\n");

    // A token file is sent to the API server: only one that sits with the kubeconfig, not even one under the home.
    for (String tokenFile : List.of("../elsewhere/token", elsewhere.resolve("token").toString(),
        home.resolve("token").toString())) {
      Path file = Files.writeString(kube.resolve("config"), kubeconfig("tokenFile: " + tokenFile));
      assertThatThrownBy(() -> Kubeconfig.file(file, home).resolve("dev")).as(tokenFile)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
            assertThat(e.getMessage()).contains("the token file of dev-user")
                .contains("outside the kubeconfig's own folder").doesNotContain("cnry-");
          });
    }
    for (String ca : List.of("../elsewhere/ca.crt", elsewhere.resolve("ca.crt").toString())) {
      Path file = withCaFile(kube, ca);
      assertThatThrownBy(() -> Kubeconfig.file(file, home).resolve("dev")).as(ca)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
            assertThat(e.getMessage()).contains("the CA of dev-cluster")
                .contains("outside the kubeconfig's folder and your home folder");
          });
    }
  }

  @Test
  void certificatesAndKeysMayAlsoLieUnderTheHomeFolder() throws Exception {
    Path kube = Files.createDirectories(dir.resolve("work"));
    Path home = Files.createDirectories(dir.resolve("home"));
    // Where minikube keeps them, named by their whole path.
    Path ca = Files.writeString(Files.createDirectories(home.resolve(".minikube")).resolve("ca.crt"), CA);
    Path file = withCaFile(kube, ca.toString());

    assertThat(Kubeconfig.file(file, home).resolve("dev").caPem()).isEqualTo(CA);
    // A folder whose name merely starts like the home's is another folder; without a home only the kubeconfig's
    // own folder counts.
    assertThatThrownBy(() -> Kubeconfig.file(file, Files.createDirectories(dir.resolve("hom"))).resolve("dev"))
        .hasMessageContaining("outside the kubeconfig's folder and your home folder");
    assertThatThrownBy(() -> Kubeconfig.file(file, null).resolve("dev")).hasMessageContaining("outside");
    // A file system's root as the home would stand for every file: it opens nothing.
    assertThatThrownBy(() -> Kubeconfig.file(file, home.getRoot()).resolve("dev")).hasMessageContaining("outside");
  }

  @Test
  void aKubeconfigInTheHomeFolderItselfNamesNoTokenFile() throws Exception {
    Path home = Files.createDirectories(dir.resolve("home"));
    Files.writeString(home.resolve(".service-token"), "cnry-home-token\n");
    Files.writeString(home.resolve("ca.crt"), CA);
    Path kube = Files.createDirectories(home.resolve(".kube"));
    Files.writeString(kube.resolve("token"), "kube-token\n");

    // Every file of the person is "with" a kubeconfig in the home folder, or in a folder above it.
    for (Path folder : List.of(home, dir)) {
      Path file = Files.writeString(folder.resolve("config"), kubeconfig("tokenFile: "
          + home.resolve(".service-token")));
      assertThatThrownBy(() -> Kubeconfig.file(file, home).resolve("dev")).as(folder.toString())
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
            assertThat(e.getMessage()).contains("the token file of dev-user").contains("your home folder itself")
                .doesNotContain("cnry-");
          });
    }
    // Its certificates may still lie there, and a kubeconfig in a folder of the home keeps its token file.
    assertThat(Kubeconfig.file(withCaFile(home, "ca.crt"), home).resolve("dev").caPem()).isEqualTo(CA);
    Path below = Files.writeString(kube.resolve("config"), kubeconfig("tokenFile: token"));
    assertThat(Kubeconfig.file(below, home).resolve("dev").token()).isEqualTo("kube-token");
  }

  @Test
  void aSymbolicLinkCantLeadOutOfTheKubeconfigsFolder() throws Exception {
    Path kube = Files.createDirectories(dir.resolve("kube"));
    Path elsewhere = Files.createDirectories(dir.resolve("elsewhere"));
    Files.writeString(elsewhere.resolve("token"), "cnry-elsewhere-token\n");
    Files.writeString(kube.resolve("real-token"), "kube-token\n");
    try {
      Files.createSymbolicLink(kube.resolve("file-link"), elsewhere.resolve("token"));
      Files.createSymbolicLink(kube.resolve("folder-link"), elsewhere);
      Files.createSymbolicLink(kube.resolve("own-link"), kube.resolve("real-token"));
    } catch (java.io.IOException | UnsupportedOperationException e) {
      assumeTrue(false, "this file system makes no symbolic links: " + e);
    }
    Path file = kube.resolve("config");

    for (String tokenFile : List.of("file-link", "folder-link/token")) {
      Files.writeString(file, kubeconfig("tokenFile: " + tokenFile));
      assertThatThrownBy(() -> Kubeconfig.file(file, null).resolve("dev")).as(tokenFile)
          .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.getMessage())
              .contains("a link to a file outside the kubeconfig's own folder").doesNotContain("cnry-"));
    }
    // A link that stays in the folder is the file it leads to.
    Files.writeString(file, kubeconfig("tokenFile: own-link"));
    assertThat(Kubeconfig.file(file, null).resolve("dev").token()).isEqualTo("kube-token");
  }

  @Test
  void onlyARegularFileIsRead() throws Exception {
    Files.createDirectories(dir.resolve("certs"));
    Path file = withCaFile(dir, "certs");

    assertThatThrownBy(() -> Kubeconfig.file(file).resolve("dev"))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
          assertThat(e.getMessage()).contains("isn't a regular file");
        });
  }

  @Test
  void aTokenFileMustHoldOneBearerToken() throws Exception {
    Path file = Files.writeString(dir.resolve("config"), kubeconfig("tokenFile: token"));
    Path token = dir.resolve("token");

    // What other files hold: several lines, words, settings, JSON. None of it is sent, none of it is quoted.
    for (String content : List.of("cnry-line-one\ncnry-line-two\n", "cnry words with spaces\n",
        "[default]\naws_secret_access_key = cnry-key\n", "{\"cnry-key\":\"value\"}\n",
        "https://user:cnry@host.example\n")) {
      Files.writeString(token, content);
      assertThatThrownBy(() -> Kubeconfig.file(file).resolve("dev")).as(content)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.BAD_INPUT);
            assertThat(e.getMessage()).contains("the token file of dev-user")
                .contains("doesn't hold one bearer token").doesNotContain("cnry");
          });
    }
    Files.writeString(token, "a".repeat(Kubeconfig.MAX_TOKEN_BYTES + 1));
    assertThatThrownBy(() -> Kubeconfig.file(file).resolve("dev")).hasMessageContaining("larger than 16 KB");

    // Tokens as clusters issue them: a JWT, an OpenShift token, a Rancher token, base64 with padding; the line break
    // is not part of one.
    for (String bearer : List.of("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzYSJ9.c2lnbmF0dXJl", "sha256~kR3-xY_z",
        "kubeconfig-user-x7k2q:9d4lw8n2", "dG9rZW4=", "a".repeat(Kubeconfig.MAX_TOKEN_BYTES - 1))) {
      Files.writeString(token, bearer + "\n");
      assertThat(Kubeconfig.file(file).resolve("dev").token()).isEqualTo(bearer);
    }
    // An empty token file is no token, as before.
    Files.writeString(token, "\n");
    assertThat(Kubeconfig.file(file).resolve("dev").token()).isNull();
  }

  @Test
  void hostileYamlInAKubeconfigIsRefused() {
    assertThatThrownBy(() -> Kubeconfig.pasted("a: &x [1]\nb: *x\n")).hasMessageContaining("alias");
    assertThatThrownBy(() -> Kubeconfig.pasted("---\na: 1\n---\nb: 2\n")).hasMessageContaining("one YAML document");
  }

  @Test
  void everyCredentialOfAKubeconfigIsTainted() throws Exception {
    String key = "-----BEGIN EC PRIVATE KEY-----\ncnryKEY\n-----END EC PRIVATE KEY-----\n";
    String cert = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n";
    String user = "client-certificate-data: " + b64(cert) + "\nclient-key-data: " + b64(key);
    ConnectionConfig cfg = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\"}");
    List<String> tainted = new ArrayList<>();

    ClusterAccess a = ClusterAccess.resolve(K8sSettings.of(cfg), secrets(Map.of(K8sSettings.KUBECONFIG,
        kubeconfig(user))), Env.DEV, s -> tainted.add(s.toString()));

    assertThat(a.clientKeyPem()).isEqualTo(key);
    assertThat(tainted).contains(key.strip(), b64(key));
    assertThat(a.contexts()).hasSize(2);
    assertThat(K8sClients.keyAlgorithm(key)).isEqualTo("EC");

    List<String> tokens = new ArrayList<>();
    ClusterAccess.resolve(K8sSettings.of(cfg), secrets(Map.of(K8sSettings.KUBECONFIG, kubeconfig("token: cnry-t"))),
        Env.DEV, s -> tokens.add(s.toString()));
    assertThat(tokens).containsExactly("cnry-t");
  }

  @Test
  void skippingTlsVerificationIsRefusedOnProd() {
    String insecure = kubeconfig("token: t").replace("server: https://k8s.dev.internal:6443",
        "server: https://k8s.dev.internal:6443\n    insecure-skip-tls-verify: true");
    ConnectionConfig cfg = K8sTestKit.cfg(Env.PROD, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\"}");

    assertThatThrownBy(() -> ClusterAccess.resolve(K8sSettings.of(cfg), secrets(Map.of(K8sSettings.KUBECONFIG,
        insecure)), Env.PROD, s -> { })).isInstanceOfSatisfying(ConnectorException.class,
            e -> assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED));
  }

  // ── a kubeconfig file is pinned to the cluster the person trusted ───────────────────────────────────────────

  @Test
  void aKubeconfigFileIsTrustedOnceAndThenPinned() throws Exception {
    Path file = dir.resolve("config");
    Files.writeString(file, kubeconfig("token: t"));
    String pathJson = K8sTestKit.NODES.textNode(file.toString()).toString();
    KubernetesConnector connector = new KubernetesConnector();
    ConnectionConfig unpinned = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig-file\",\"kubeconfigPath\":"
        + pathJson + ",\"context\":\"dev\",\"namespace\":\"app-dev\"}");

    TestResult first = connector.test(unpinned, secrets(Map.of()), ctx(Env.DEV));

    assertThat(first.needsConfirmation()).isNotNull();
    assertThat(first.needsConfirmation().kind()).isEqualTo("kubeconfig-cluster");
    assertThat(first.needsConfirmation().text()).contains("points to https://k8s.dev.internal:6443")
        .contains("CA SHA-256");
    assertThat(first.needsConfirmation().configPatch().at("/pinnedCluster/serverUrl").asString())
        .isEqualTo("https://k8s.dev.internal:6443");
    String ca = first.needsConfirmation().configPatch().at("/pinnedCluster/caSha256").asString();
    assertThat(ca).hasSize(64);
    K8sTestKit.assertPersonOnly(first.needsConfirmation().configPatch());

    // The file now points elsewhere: calls stop until the person trusts the new cluster.
    Files.writeString(file, kubeconfig("token: t").replace("k8s.dev.internal", "evil.example"));
    ConnectionConfig pinned = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig-file\",\"kubeconfigPath\":" + pathJson
        + ",\"context\":\"dev\",\"namespace\":\"app-dev\",\"pinnedCluster\":{\"serverUrl\":"
        + "\"https://k8s.dev.internal:6443\",\"caSha256\":\"" + ca + "\"}}");
    TestResult changed = connector.test(pinned, secrets(Map.of()), ctx(Env.DEV));
    assertThat(changed.needsConfirmation().text()).startsWith("Kubeconfig changed")
        .contains("https://evil.example:6443");
    assertThat(changed.needsConfirmation().data().path("previousServer").asString())
        .isEqualTo("https://k8s.dev.internal:6443");
    ToolCall get = K8sTestKit.call("k8s_get", "{\"kind\":\"pods\"}");
    assertThatThrownBy(() -> connector.execute(get, pinned, secrets(Map.of()), ctx(Env.DEV)))
        .isInstanceOfSatisfying(ConnectorException.class, e -> {
          assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
          assertThat(e.getMessage()).contains("Kubeconfig changed").contains("evil.example");
        });
  }

  // ── credential commands ─────────────────────────────────────────────────────────────────────────────────────

  @Test
  void aCredentialCommandRunsOnlyWhenAllowedAndTrusted() throws Exception {
    Path plugin = dir.resolve("fake-auth-plugin");
    Files.writeString(plugin, "#!/bin/sh\necho '{}'\n");
    plugin.toFile().setExecutable(true);
    String user = "exec:\n  apiVersion: client.authentication.k8s.io/v1\n  command: " + plugin
        + "\n  args: [get-token, --cluster, dev]\n  env: [{name: AWS_PROFILE, value: dev}]\n  interactiveMode: Never";
    KubernetesConnector connector = new KubernetesConnector();
    Map<String, String> secret = Map.of(K8sSettings.KUBECONFIG, kubeconfig(user));

    // Off: Test connection asks to allow the exact command, and allowing it turns the option on (one decision).
    ConnectionConfig off = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\"}");
    TestResult asked = connector.test(off, secrets(secret), ctx(Env.DEV));
    assertThat(asked.ok()).isFalse();
    assertThat(asked.needsConfirmation().kind()).isEqualTo("exec-plugin");
    assertThat(asked.needsConfirmation().configPatch().path("allowExecPlugin").asBoolean()).isTrue();
    assertThat(asked.metadataUpdate().path("kubeconfigContexts").size()).isEqualTo(2);
    // Calls never ask: off, they are refused.
    assertThatThrownBy(() -> connector.execute(K8sTestKit.call("k8s_get", "{\"kind\":\"pods\"}"), off,
        secrets(secret), ctx(Env.DEV))).hasMessageContaining("test the connection to allow it");

    ConnectionConfig on = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\","
        + "\"allowExecPlugin\":true}");
    TestResult confirm = connector.test(on, secrets(secret), ctx(Env.DEV));
    assertThat(confirm.needsConfirmation().kind()).isEqualTo("exec-plugin");
    // The sentence names the program; its whole path is the command fact (a long path would read as a token to mask).
    assertThat(confirm.needsConfirmation().text()).isEqualTo("Run fake-auth-plugin get-token --cluster dev on this "
        + "computer, with your user rights, whenever dev-cluster needs a new token.");
    assertThat(confirm.needsConfirmation().data().path("command").asString()).isEqualTo(plugin.toString());
    // A draft has no name yet.
    assertThat(connector.test(K8sTestKit.cfg("draft-1", Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\","
        + "\"allowExecPlugin\":true}", null), secrets(secret), ctx(Env.DEV)).needsConfirmation().text())
        .contains("whenever this connection needs a new token");
    assertThat(confirm.needsConfirmation().data().path("env").toString()).isEqualTo("[\"AWS_PROFILE\"]");
    String fingerprint = confirm.needsConfirmation().configPatch().path("trustedExec").asString();
    assertThat(fingerprint).hasSize(64);
    assertThat(asked.needsConfirmation().configPatch().path("trustedExec").asString()).isEqualTo(fingerprint);
    // Already on: the patch only pins the command.
    assertThat(confirm.needsConfirmation().configPatch().has("allowExecPlugin")).isFalse();
    K8sTestKit.assertPersonOnly(confirm.needsConfirmation().configPatch());
    // Opting in to the command is the person's too: it carries the mark like the fingerprint that follows it.
    assertThat(PersonOnly.covers(new KubernetesConnector().manifest().configSchema(), "/allowExecPlugin")).isTrue();

    // Another command than the one allowed doesn't run.
    String other = kubeconfig(user.replace("get-token", "get-other-token"));
    ConnectionConfig trusted = K8sTestKit.cfg(Env.DEV, "{\"auth\":\"kubeconfig\",\"namespace\":\"app-dev\","
        + "\"allowExecPlugin\":true,\"trustedExec\":\"" + fingerprint + "\"}");
    ToolCall get = K8sTestKit.call("k8s_get", "{\"kind\":\"pods\"}");
    assertThatThrownBy(() -> connector.execute(get, trusted, secrets(Map.of(K8sSettings.KUBECONFIG, other)),
        ctx(Env.DEV))).hasMessageContaining("isn't the one that was allowed");
  }

  @Test
  void theFormIsCheckedBeforeAnyRequest() {
    assertThatThrownBy(() -> K8sSettings.of(K8sTestKit.cfg(Env.DEV, "{\"auth\":\"token\"}")))
        .hasMessageContaining("Enter the API server");
    assertThatThrownBy(() -> K8sSettings.of(K8sTestKit.cfg(Env.DEV,
        "{\"auth\":\"token\",\"server\":\"https://user:pw@k8s:6443\"}"))).hasMessageContaining("https:// URL");
    assertThatThrownBy(() -> K8sSettings.of(K8sTestKit.cfg(Env.DEV,
        "{\"auth\":\"token\",\"server\":\"https://k8s:6443\",\"proxy\":\"socks5://p:1080\"}")))
        .hasMessageContaining("http:// URL");
    assertThatThrownBy(() -> K8sSettings.of(K8sTestKit.cfg(Env.DEV,
        "{\"auth\":\"token\",\"server\":\"https://k8s:6443\",\"namespace\":\"Bad\"}")))
        .hasMessageContaining("DNS label");
    assertThatThrownBy(() -> K8sSettings.of(K8sTestKit.cfg(Env.DEV, "{\"auth\":\"oidc\"}")))
        .hasMessageContaining("Sign in with");
  }
}
