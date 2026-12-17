package com.gaterook.connectors.kubernetes;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connectors.kubernetes.YamlTrees.YamlException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A kubeconfig read by our own mapper (report 08 §4), not Fabric8's {@code KubeConfigUtils}: that one sits in an
 * internal package, merges files and runs exec plugins while it does. Only what one context names is used, and every
 * way of signing in that GateRook doesn't run itself is refused with a reason: auth providers (OIDC refresh),
 * basic auth, impersonation.
 *
 * <p>A pasted kubeconfig is a secret and has no folder, so it must carry its certificates and keys inline
 * ({@code *-data}); a kubeconfig file may name files next to it, as kubectl allows.
 *
 * <p>Those file names are not the person's decision the way the cluster and the credential command are: Test
 * connection shows and pins those two, not the files, and a kubeconfig file can come from anywhere (an AI app's import
 * proposal may name one). So only what kubectl setups on a desktop need is read
 * ({@link #file(String, String, boolean)}): regular files in the kubeconfig's own folder or, for certificates and
 * keys, under the person's home folder (minikube keeps them in {@code ~/.minikube}), by their real path. A token
 * file's content leaves this computer as the bearer token, so it must sit with the kubeconfig and hold one token and
 * nothing else; a kubeconfig that lies in the home folder itself has every file of the person with it, so it names
 * no token file.
 */
final class Kubeconfig {

  static final int MAX_BYTES = 1 << 20;
  /** A token file's size: bearer tokens are JWTs of a few kilobytes at most. */
  static final int MAX_TOKEN_BYTES = 16 << 10;

  /**
   * A bearer token: one line without spaces, of the characters HTTP gives one (RFC 6750 {@code b64token}) and the
   * colon inside the tokens Rancher issues.
   */
  private static final Pattern BEARER_TOKEN = Pattern.compile("[A-Za-z0-9._~+/:-]+=*");

  /** One context of the file, for the form's "Context" list: names and servers are not secret. */
  record Context(String name, String server) {}

  /** What one context says, resolved; secrets are plain strings here and tainted by the caller. */
  record Resolved(String context, URI server, String caPem, boolean insecure, String tlsServerName, URI proxy,
      String namespace, String token, String clientCertPem, String clientKeyPem, ObjectNode exec, Path dir) {}

  private final Map<String, JsonNode> clusters;
  private final Map<String, JsonNode> users;
  private final Map<String, JsonNode> contexts;
  private final String currentContext;
  private final Path dir;
  /** The person's home folder, where a kubeconfig file may also name certificates and keys; {@code null}: nowhere. */
  private final Path home;

  private Kubeconfig(Map<String, JsonNode> clusters, Map<String, JsonNode> users, Map<String, JsonNode> contexts,
      String currentContext, Path dir, Path home) {
    this.clusters = clusters;
    this.users = users;
    this.contexts = contexts;
    this.currentContext = currentContext;
    this.dir = dir;
    this.home = home;
  }

  /** A pasted kubeconfig (the secret {@code /kubeconfig}). */
  static Kubeconfig pasted(String text) throws ConnectorException {
    return parse(text, null, null);
  }

  /** The kubeconfig file on this computer, read now (the gateway doesn't copy it). */
  static Kubeconfig file(Path path) throws ConnectorException {
    return file(path, homeFolder());
  }

  /** {@code home}: the person's home folder ({@code user.home}), or {@code null}. */
  static Kubeconfig file(Path path, Path home) throws ConnectorException {
    try {
      if (!Files.isRegularFile(path)) {
        throw ConnectorException.unavailable("The kubeconfig file " + path + " doesn't exist on this computer.", null);
      }
      if (Files.size(path) > MAX_BYTES) {
        throw ConnectorException.badInput("The kubeconfig file " + path + " is larger than 1 MB.");
      }
      // Absolute, so that the files it names are judged by where they are, whatever the working folder is.
      return parse(Files.readString(path, StandardCharsets.UTF_8), path.toAbsolutePath().normalize().getParent(),
          home);
    } catch (IOException e) {
      throw ConnectorException.unavailable("The kubeconfig file " + path + " can't be read: " + e.getMessage(), e);
    }
  }

  private static Path homeFolder() {
    String home = System.getProperty("user.home");
    if (home == null || home.isBlank()) {
      return null;
    }
    try {
      return Path.of(home).toAbsolutePath().normalize();
    } catch (InvalidPathException e) {
      return null;
    }
  }

  private static Kubeconfig parse(String text, Path dir, Path home) throws ConnectorException {
    List<JsonNode> docs;
    try {
      docs = YamlTrees.documents(text, MAX_BYTES);
    } catch (YamlException e) {
      throw ConnectorException.badInput("The kubeconfig isn't valid YAML. " + e.getMessage());
    }
    if (docs.size() != 1 || !docs.get(0).isObject()) {
      throw ConnectorException.badInput("The kubeconfig must be one YAML document of kind Config.");
    }
    JsonNode root = docs.get(0);
    return new Kubeconfig(named(root, "clusters", "cluster"), named(root, "users", "user"),
        named(root, "contexts", "context"), root.path("current-context").asString(null), dir, home);
  }

  private static Map<String, JsonNode> named(JsonNode root, String list, String item) throws ConnectorException {
    Map<String, JsonNode> out = new LinkedHashMap<>();
    for (JsonNode n : root.path(list)) {
      String name = n.path("name").asString(null);
      if (name == null) {
        throw ConnectorException.badInput("An entry of " + list + " in the kubeconfig has no name.");
      }
      out.put(name, n.path(item));
    }
    return out;
  }

  /** Every context with the server of its cluster, in file order. */
  List<Context> contexts() {
    List<Context> out = new ArrayList<>();
    for (Map.Entry<String, JsonNode> c : contexts.entrySet()) {
      JsonNode cluster = clusters.get(c.getValue().path("cluster").asString(""));
      out.add(new Context(c.getKey(), cluster == null ? null : cluster.path("server").asString(null)));
    }
    return out;
  }

  /** The file's {@code current-context} when it names a context of the file, or {@code null}. */
  String currentContext() {
    return currentContext != null && contexts.containsKey(currentContext) ? currentContext : null;
  }

  /** The namespace context {@code name} sets, or {@code null}: read without resolving its user. */
  String namespaceOf(String name) {
    JsonNode ctx = name == null ? null : contexts.get(name);
    String ns = ctx == null ? null : ctx.path("namespace").asString(null);
    return ns == null || ns.isBlank() ? null : ns.strip();
  }

  /**
   * The file name of the credential command context {@code name}'s user runs ({@code gke-gcloud-auth-plugin}), or
   * {@code null}: only read, never run.
   */
  String execCommandOf(String name) {
    JsonNode ctx = name == null ? null : contexts.get(name);
    JsonNode user = ctx == null ? null : users.get(ctx.path("user").asString(""));
    String command = user == null ? null : user.path("exec").path("command").asString(null);
    if (command == null || command.isBlank()) {
      return null;
    }
    String plain = command.strip().replace('\\', '/');
    return plain.substring(plain.lastIndexOf('/') + 1);
  }

  /** The API server of every cluster with the contexts that use it, in file order (token sign-in offers them). */
  Map<String, List<String>> servers() {
    Map<String, List<String>> out = new LinkedHashMap<>();
    for (Map.Entry<String, JsonNode> c : contexts.entrySet()) {
      JsonNode cluster = clusters.get(c.getValue().path("cluster").asString(""));
      String server = cluster == null ? null : cluster.path("server").asString(null);
      if (server != null && server.startsWith("https://")) {
        out.computeIfAbsent(server, k -> new ArrayList<>()).add(c.getKey());
      }
    }
    return out;
  }

  static ArrayNode contextsTree(List<Context> contexts) {
    ArrayNode out = JsonNodeFactory.instance.arrayNode();
    for (Context c : contexts) {
      ObjectNode n = out.addObject().put("name", c.name());
      if (c.server() != null) {
        n.put("server", c.server());
      }
    }
    return out;
  }

  /** The context {@code name}, or the file's current context when {@code name} is null. */
  Resolved resolve(String name) throws ConnectorException {
    String ctxName = name != null ? name : currentContext;
    if (ctxName == null) {
      throw ConnectorException.badInput("The kubeconfig has no current-context: pick a context. Contexts: "
          + String.join(", ", contexts.keySet()) + ".");
    }
    JsonNode ctx = contexts.get(ctxName);
    if (ctx == null) {
      throw ConnectorException.badInput("The kubeconfig has no context " + ctxName + ". Contexts: "
          + String.join(", ", contexts.keySet()) + ".");
    }
    String clusterName = ctx.path("cluster").asString("");
    JsonNode cluster = clusters.get(clusterName);
    if (cluster == null) {
      throw ConnectorException.badInput("Context " + ctxName + " names the cluster " + clusterName
          + ", which the kubeconfig doesn't define.");
    }
    String userName = ctx.path("user").asString("");
    JsonNode user = userName.isEmpty() ? JsonNodeFactory.instance.objectNode() : users.get(userName);
    if (user == null) {
      throw ConnectorException.badInput("Context " + ctxName + " names the user " + userName
          + ", which the kubeconfig doesn't define.");
    }
    URI server = K8sSettings.apiServer(cluster.path("server").asString(""));
    String ca = data(cluster, "certificate-authority-data", "certificate-authority", "the CA of " + clusterName);
    URI proxy = null;
    String proxyUrl = cluster.path("proxy-url").asString(null);
    if (proxyUrl != null && !proxyUrl.isBlank()) {
      try {
        proxy = URI.create(proxyUrl.strip());
      } catch (IllegalArgumentException e) {
        proxy = null;
      }
      if (proxy == null || !"http".equalsIgnoreCase(proxy.getScheme()) || proxy.getHost() == null) {
        throw ConnectorException.badInput("The kubeconfig's proxy-url must be an http:// proxy with a host.");
      }
    }
    for (String refused : new String[] {"username", "password"}) {
      if (user.has(refused)) {
        throw ConnectorException.badInput("User " + userName + " signs in with a user name and password, which "
            + "Kubernetes no longer accepts. Use a token or a credential command.");
      }
    }
    if (user.has("auth-provider")) {
      throw ConnectorException.badInput("User " + userName + " signs in through the auth provider "
          + user.path("auth-provider").path("name").asString("?") + ", which GateRook doesn't run. Use a token "
          + "or a credential command (exec).");
    }
    if (user.has("as") || user.has("as-groups") || user.has("as-uid") || user.has("as-user-extra")) {
      throw ConnectorException.badInput("User " + userName + " impersonates another user; GateRook connects as "
          + "the identity itself. Use a kubeconfig without as/as-groups.");
    }
    String token = user.path("token").asString(null);
    if (token == null && user.has("tokenFile")) {
      token = file(user.path("tokenFile").asString(), "the token file of " + userName, true);
    }
    String cert = data(user, "client-certificate-data", "client-certificate", "the client certificate of "
        + userName);
    String key = data(user, "client-key-data", "client-key", "the client key of " + userName);
    if ((cert == null) != (key == null)) {
      throw ConnectorException.badInput("User " + userName + " has a client certificate without its key, or a key "
          + "without its certificate.");
    }
    ObjectNode exec = user.get("exec") instanceof ObjectNode e ? e : null;
    String ns = ctx.path("namespace").asString(null);
    return new Resolved(ctxName, server, ca, cluster.path("insecure-skip-tls-verify").asBoolean(false),
        cluster.path("tls-server-name").asString(null), proxy, ns, token == null || token.isBlank() ? null : token,
        cert, key, exec, dir);
  }

  /** {@code field-data} (base64 of PEM) or, in a file only, {@code field} (a path next to the kubeconfig). */
  private String data(JsonNode node, String dataField, String pathField, String what) throws ConnectorException {
    String b64 = node.path(dataField).asString(null);
    if (b64 != null && !b64.isBlank()) {
      try {
        return new String(Base64.getMimeDecoder().decode(b64.strip()), StandardCharsets.UTF_8);
      } catch (IllegalArgumentException e) {
        throw ConnectorException.badInput(what + " (" + dataField + ") isn't valid base64.");
      }
    }
    String path = node.path(pathField).asString(null);
    if (path == null || path.isBlank()) {
      return null;
    }
    return file(path, what, false);
  }

  /**
   * The text of a file the kubeconfig file names, relative to its folder like kubectl reads it.
   *
   * <p>Read only when it is a regular file inside the kubeconfig's own folder or, unless it is a token file, the
   * person's home folder. Where it is, is judged twice: by the path as written, so that nothing outside those folders
   * is even looked at, and by the real path, so that neither {@code ..} nor a symbolic link leads out of them; the
   * real path is what is read, never more than the limit. A token file must then hold one bearer token: its content
   * is sent to the API server, and one line of token characters can't be a key file or a credentials file.
   *
   * @param token whether the file's content is the bearer token
   */
  private String file(String path, String what, boolean token) throws ConnectorException {
    if (dir == null) {
      throw ConnectorException.badInput("The pasted kubeconfig refers to a file for " + what + ". Paste the -data "
          + "form instead: kubectl config view --raw --minify --flatten.");
    }
    Path p;
    try {
      p = dir.resolve(path).normalize();
    } catch (InvalidPathException e) {
      throw ConnectorException.badInput("The kubeconfig names a file for " + what + " whose path isn't valid.");
    }
    if (token && holdsHome(dir)) {
      throw ConnectorException.badInput("The kubeconfig names a file for " + what + ", and it lies in your home "
          + "folder itself, where a file with it could be any file of yours. Move the kubeconfig and its token file "
          + "into a folder of their own, or put the token into the kubeconfig.");
    }
    // The folders as the person wrote them and as the file system has them (a home behind a link, /tmp on macOS).
    List<Path> real = new ArrayList<>();
    List<Path> written = new ArrayList<>();
    for (Path folder : token || home == null ? List.of(dir) : List.of(dir, home)) {
      try {
        Path there = folder.toRealPath();
        // A file system's root is no such folder: it would stand for every file.
        if (folder.getParent() != null && there.getParent() != null) {
          written.add(folder);
          real.add(there);
        }
      } catch (IOException e) {
        // A folder that isn't there holds nothing to read.
      }
    }
    String allowed = token ? "the kubeconfig's own folder" : "the kubeconfig's folder and your home folder";
    String instead = token ? "Move it there, or put the token into the kubeconfig."
        : "Move it there, or put its content into the kubeconfig: kubectl config view --raw --flatten.";
    if (!inside(p, written) && !inside(p, real)) {
      throw ConnectorException.badInput("The kubeconfig names " + p + " for " + what + ", which is outside " + allowed
          + ". " + instead);
    }
    int max = token ? MAX_TOKEN_BYTES : MAX_BYTES;
    byte[] bytes;
    try {
      Path file = p.toRealPath();
      if (!inside(file, real)) {
        throw ConnectorException.badInput("The kubeconfig names " + p + " for " + what + ", which is a link to a "
            + "file outside " + allowed + ". " + instead);
      }
      if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
        throw ConnectorException.badInput("The kubeconfig names " + p + " for " + what + ", which isn't a regular "
            + "file.");
      }
      // Bounded by what is read, not by the size the file system reports: a file can grow, a device has no size.
      try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
        bytes = in.readNBytes(max + 1);
      }
    } catch (IOException e) {
      throw ConnectorException.unavailable("The kubeconfig names " + p + " for " + what + ", which can't be read.",
          e);
    }
    if (bytes.length > max) {
      throw ConnectorException.badInput(what + " (" + p + ") is larger than " + (token ? "16 KB." : "1 MB."));
    }
    String text = new String(bytes, StandardCharsets.UTF_8);
    if (!token) {
      return text;
    }
    String bearer = text.strip();
    if (!bearer.isEmpty() && !BEARER_TOKEN.matcher(bearer).matches()) {
      // Never quoted: whatever the file holds instead of a token may be a secret.
      throw ConnectorException.badInput(what + " (" + p + ") doesn't hold one bearer token: a single line of "
          + "letters, digits and - . _ ~ + / : =. Nothing of it was sent.");
    }
    return bearer;
  }

  /**
   * Whether {@code folder} is the person's home folder or one above it, as written or by its real path: everything
   * the person keeps is inside such a folder.
   */
  private boolean holdsHome(Path folder) {
    if (home == null) {
      return false;
    }
    if (home.startsWith(folder)) {
      return true;
    }
    try {
      return home.toRealPath().startsWith(folder.toRealPath());
    } catch (IOException e) {
      return false;
    }
  }

  private static boolean inside(Path file, List<Path> folders) {
    for (Path folder : folders) {
      if (file.startsWith(folder)) {
        return true;
      }
    }
    return false;
  }
}
