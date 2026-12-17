package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import java.time.Duration;
import java.util.Locale;
import tools.jackson.databind.JsonNode;

/**
 * The SSH tunnel of a database connection as {@link SshTunnels} uses it: the {@code sshTunnel} section that
 * {@code tunnel.schema.json} adds to the connector's form. Secrets are only named here (the pointers under
 * {@code /sshTunnel/credentials}); their values come from the call's {@code SecretResolver}.
 *
 * @param target          the SSH server and the user GateRook signs in as
 * @param credentials     how it signs in, the SSH connector's methods
 * @param hostKeys        the SSH server's trusted keys, pinned by Test connection's Trust ({@code /sshTunnel/hostKeys})
 * @param legacyAlgorithms ssh-rsa (SHA-1), CBC ciphers and hmac-sha1 for an old SSH server
 * @param docker          the server is a container in Docker on the SSH server, or {@code null}
 */
record SshTunnelSettings(SshSettings.Target target, SshSettings.Credentials credentials,
    SshSettings.HostKeyConfig hostKeys, boolean legacyAlgorithms, Docker docker) {

  static final String POINTER = "/sshTunnel";
  /** TCP and key exchange with the SSH server, as the SSH connector's default. */
  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);

  private static final String USER = "^[A-Za-z_][A-Za-z0-9_.-]{0,63}$";
  /** A Docker network's name as Docker allows it, or its ID (12 to 64 hexadecimal digits match too). */
  private static final java.util.regex.Pattern NETWORK = java.util.regex.Pattern.compile(
      "[A-Za-z0-9][A-Za-z0-9_.-]{0,254}");

  /**
   * How GateRook asks the SSH server's Docker where the server's container is (docs/ssh-tunnels.md, "A server in
   * Docker on the SSH server").
   *
   * @param network the Docker network the server's container is in, by name or ID; {@code null} while not chosen
   * @param access  the channel Docker is asked through
   * @param apiHost the Docker API's loopback host on the SSH server for {@link Access#API}, else {@code null}
   * @param apiPort its port, else 0
   */
  record Docker(String network, Access access, String apiHost, int apiPort) {

    /** The channels to Docker: an exec of the Docker CLI, the same with {@code sudo -n}, or a Docker API address. */
    enum Access {
      CLI("cli", "Docker CLI"),
      SUDO("sudo", "Docker CLI with sudo"),
      API("api", "Docker API address");

      final String wire;
      final String title;

      Access(String wire, String title) {
        this.wire = wire;
        this.title = title;
      }
    }

    /** {@code 127.0.0.1:2375}, {@code [::1]:2375}. */
    String apiAddress() {
      return apiHost == null ? null : SshTunnels.target(apiHost, apiPort);
    }
  }

  /** Whether the connection goes through an SSH server: its section names one. */
  static boolean configured(ConnectionConfig cfg) {
    JsonNode t = cfg.config() == null ? null : cfg.config().path("sshTunnel");
    return t != null && t.isObject() && !t.path("host").asString("").isBlank();
  }

  /** The settings of a connection that has a tunnel ({@link #configured}). */
  static SshTunnelSettings of(ConnectionConfig cfg) throws ConnectorException {
    JsonNode t = cfg.config().path("sshTunnel");
    String host = t.path("host").asString("").strip();
    if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
      host = host.substring(1, host.length() - 1);
    }
    if (host.isEmpty() || host.length() > 253
        || host.chars().anyMatch(ch -> ch <= ' ' || ch == '/' || ch == '@' || ch == '[' || ch == ']' || ch == 0x7f)) {
      throw ConnectorException.badInput("The SSH tunnel's host must be a host name or an address.");
    }
    JsonNode portNode = t.path("port");
    int port = portNode.isMissingNode() || portNode.isNull() ? 22 : portNode.asInt(-1);
    if (port < 1 || port > 65535) {
      throw ConnectorException.badInput("The SSH tunnel's port must be 1–65535.");
    }
    String user = t.path("username").asString("").strip();
    if (!user.matches(USER)) {
      throw ConnectorException.badInput("The SSH tunnel's user must be a user name such as deploy.");
    }
    JsonNode credentials = t.path("credentials");
    if (!credentials.isObject()) {
      throw ConnectorException.badInput("Choose how GateRook signs in to the SSH tunnel's server.");
    }
    SshSettings.Credentials c = SshSettings.credentials(credentials, POINTER + "/credentials");
    return new SshTunnelSettings(new SshSettings.Target(host.toLowerCase(Locale.ROOT), port, user), c,
        SshSettings.hostKeys(t.path("hostKeys"), POINTER + "/hostKeys"), t.path("legacyAlgorithms").asBoolean(false),
        docker(t.path("docker")));
  }

  /**
   * The {@code docker} part of the section: {@code null} while its {@code mode} is {@code off} (the default), else how
   * GateRook asks Docker ({@code cli}, {@code sudo}, {@code api}) and the network.
   */
  static Docker docker(JsonNode d) throws ConnectorException {
    if (!d.isObject()) {
      return null;
    }
    String wire = d.path("mode").asString("off").strip().toLowerCase(Locale.ROOT);
    if (wire.isEmpty() || wire.equals("off")) {
      return null;
    }
    Docker.Access access = null;
    for (Docker.Access a : Docker.Access.values()) {
      if (a.wire.equals(wire)) {
        access = a;
      }
    }
    if (access == null) {
      throw ConnectorException.badInput("Choose whether the server runs in Docker on the SSH server and how GateRook "
          + "asks Docker: off, cli, sudo or api.");
    }
    // Not chosen yet: the tunnel still opens (Trust, sign-in), the setup helper offers the networks, and a call says
    // where the server's name answers.
    String network = d.path("network").asString("").strip();
    if (network.isEmpty()) {
      network = null;
    } else if (!NETWORK.matcher(network).matches()) {
      throw ConnectorException.badInput("The Docker network must be a network's name or ID, such as shop_db.");
    }
    if (access != Docker.Access.API) {
      return new Docker(network, access, null, 0);
    }
    Docker api = api(network, d.path("apiAddress").asString(""));
    if (api == null) {
      throw ConnectorException.badInput("The Docker API address must be on the SSH server's own loopback with a port, "
          + "such as 127.0.0.1:2375: GateRook asks it over plain HTTP.");
    }
    return api;
  }

  /**
   * A Docker API address on the SSH server's own loopback ({@code 127.0.0.1:2375}, {@code localhost:2375},
   * {@code [::1]:2375}), or {@code null} when {@code address} isn't one: GateRook asks it over plain HTTP, so it never
   * leaves that computer. The SSH connector's Docker tools take the same addresses.
   */
  static Docker api(String network, String address) {
    String a = address == null ? "" : address.strip();
    int colon = a.lastIndexOf(':');
    String apiHost = colon > 0 ? a.substring(0, colon) : "";
    if (apiHost.startsWith("[") && apiHost.endsWith("]")) {
      apiHost = apiHost.substring(1, apiHost.length() - 1);
    }
    int apiPort;
    try {
      apiPort = colon > 0 ? Integer.parseInt(a.substring(colon + 1)) : -1;
    } catch (NumberFormatException e) {
      apiPort = -1;
    }
    apiHost = apiHost.toLowerCase(Locale.ROOT);
    if (!(apiHost.equals("localhost") || apiHost.equals("127.0.0.1") || apiHost.equals("::1")) || apiPort < 1
        || apiPort > 65535) {
      return null;
    }
    return new Docker(network, Docker.Access.API, apiHost, apiPort);
  }

  /** {@code deploy@bastion.example.com:22}. */
  String label() {
    return target.label();
  }

  /** "deploy · private key": how this tunnel signs in, for Test connection. */
  String signIn() {
    String how = switch (credentials.method()) {
      case VAULT_SSH_CA -> "Vault SSH CA certificate, valid " + credentials.vault().ttl().toMinutes() + " min";
      case PRIVATE_KEY -> credentials.certificate() == null ? "private key" : "private key and certificate";
      case PASSWORD -> "password";
    };
    return target.username() + " · " + how;
  }
}
