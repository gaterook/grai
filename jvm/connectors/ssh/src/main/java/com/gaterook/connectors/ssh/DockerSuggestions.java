package com.gaterook.connectors.ssh;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connectors.ssh.SshTunnels.TunnelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Docker mode's setup help (docs/ssh-tunnels.md, "A server in Docker on the SSH server"): the bridge networks of the
 * SSH server's Docker, and in the chosen network the names and ports of its running containers, those that look like
 * this connector's server first. The form's service suggestions ask for it only while Docker mode is on, so GateRook
 * runs nothing on a server the person didn't turn Docker mode on for.
 */
final class DockerSuggestions {

  /**
   * How a connector names its server, by its type: a host and a port ({@code /connection/host},
   * {@code /connection/port}), or a URL ({@code /url}) with the scheme a container usually speaks; its usual port; and
   * the images its server comes in.
   */
  private record Kind(boolean url, String scheme, int port, List<String> images) {}

  private static final Map<String, Kind> KINDS = Map.ofEntries(
      Map.entry("postgres", host(5432, "postgres", "postgis/postgis", "timescale/timescaledb", "pgvector/pgvector",
          "bitnami/postgresql", "supabase/postgres", "cockroachdb/cockroach", "yugabytedb/yugabyte")),
      Map.entry("mysql", host(3306, "mysql", "mariadb", "percona", "percona/percona-server", "bitnami/mysql",
          "bitnami/mariadb")),
      Map.entry("sqlserver", host(1433, "mcr.microsoft.com/mssql/server", "mcr.microsoft.com/azure-sql-edge")),
      Map.entry("oracle", host(1521, "gvenzl/oracle-free", "gvenzl/oracle-xe",
          "container-registry.oracle.com/database/free", "container-registry.oracle.com/database/enterprise",
          "container-registry.oracle.com/database/express")),
      Map.entry("mongodb", host(27017, "mongo", "mongodb/mongodb-community-server",
          "mongodb/mongodb-enterprise-server", "bitnami/mongodb")),
      Map.entry("redis", host(6379, "redis", "valkey/valkey", "redis/redis-stack", "redis/redis-stack-server",
          "bitnami/redis", "bitnami/valkey", "eqalpha/keydb")),
      Map.entry("trino", url("http", 8080, "trinodb/trino", "prestodb/presto")),
      Map.entry("prometheus", url("http", 9090, "prom/prometheus", "victoriametrics/victoria-metrics",
          "grafana/mimir", "thanosio/thanos")),
      Map.entry("influxdb", url("http", 8181, "influxdb", "influxdb3-core", "quay.io/influxdb/influxdb3-core")),
      Map.entry("loki", url("http", 3100, "grafana/loki")),
      Map.entry("opensearch", url("https", 9200, "opensearchproject/opensearch")),
      Map.entry("elasticsearch", url("https", 9200, "elasticsearch", "docker.elastic.co/elasticsearch/elasticsearch")),
      Map.entry("qdrant", url("http", 6333, "qdrant/qdrant")),
      Map.entry("milvus", url("http", 19530, "milvusdb/milvus")),
      Map.entry("weaviate", url("http", 8080, "semitechnologies/weaviate", "cr.weaviate.io/semitechnologies/weaviate")),
      Map.entry("chroma", url("http", 8000, "chromadb/chroma")),
      Map.entry("meilisearch", url("http", 7700, "getmeili/meilisearch")),
      Map.entry("typesense", url("http", 8108, "typesense/typesense")));

  /** Docker's own networks, which come after a project's. */
  private static final Set<String> DEFAULTS = Set.of("bridge", "host", "none");

  private DockerSuggestions() {}

  private static Kind host(int port, String... images) {
    return new Kind(false, null, port, List.of(images));
  }

  private static Kind url(String scheme, int port, String... images) {
    return new Kind(true, scheme, port, List.of(images));
  }

  static Suggestions suggest(ConnectionConfig cfg, DockerApi api, SshTunnelSettings.Docker docker, String where,
      Duration budget) {
    long deadline = System.nanoTime() + budget.toNanos();
    String source = "Docker on " + where;
    Kind kind = KINDS.get(cfg.type() == null ? "" : cfg.type().toLowerCase(Locale.ROOT));
    List<DockerApi.Network> networks;
    List<DockerApi.Container> running;
    try {
      networks = api.bridgeNetworks(left(deadline));
      running = api.running(left(deadline));
    } catch (TunnelException e) {
      return Suggestions.builder().note(e.getMessage()).build();
    }
    Suggestions.Builder b = Suggestions.builder();
    String asked = docker.network() == null ? "" : docker.network().toLowerCase(Locale.ROOT);
    DockerApi.Network chosen = asked.isEmpty() ? null : networks.stream().filter(n -> n.name().equalsIgnoreCase(asked)
        || (asked.length() >= 12 && n.id().toLowerCase(Locale.ROOT).startsWith(asked))).findFirst().orElse(null);

    List<DockerApi.Network> offered = new ArrayList<>();
    for (DockerApi.Network n : networks) {
      if (n == chosen || running.stream().anyMatch(c -> c.networks().containsKey(n.name()))) {
        offered.add(n);
      }
    }
    // The networks where the server's name, as the form holds it, answers come first; then those with a container
    // that looks like the server; Docker's own networks last.
    String host = kind == null ? "" : hostOf(cfg, kind);
    List<DockerApi.Network> answering = host.isEmpty() ? List.of() : offered.stream()
        .filter(n -> in(running, n).stream().anyMatch(c -> DockerNames.answers(c, host))).toList();
    List<DockerApi.Network> resembling = offered.stream().filter(n -> likely(kind, in(running, n))).toList();
    offered.sort(Comparator.comparing((DockerApi.Network n) -> !answering.contains(n))
        .thenComparing(n -> !resembling.contains(n)).thenComparing(n -> DEFAULTS.contains(n.name()))
        .thenComparing(DockerApi.Network::name));
    List<Suggestions.Option> networkOptions = new ArrayList<>();
    for (DockerApi.Network n : offered) {
      List<String> names = in(running, n).stream().map(DockerApi.Container::name).sorted().toList();
      networkOptions.add(new Suggestions.Option(n.name(), n.name(), names.isEmpty() ? "No running containers"
          : String.join(", ", names.subList(0, Math.min(5, names.size()))) + (names.size() > 5 ? ", …" : "")));
    }
    // While none is chosen, the one network where the name answers (else the one with a container that looks like
    // the server) is filled in.
    DockerApi.Network proposed = chosen != null ? null : answering.size() == 1 ? answering.get(0)
        : answering.isEmpty() && resembling.size() == 1 ? resembling.get(0) : null;
    if (proposed != null) {
      b.value(SshTunnels.POINTER + "/docker/network", source, proposed.name(), cap(networkOptions));
    } else {
      b.options(SshTunnels.POINTER + "/docker/network", source, cap(networkOptions));
    }
    DockerApi.Network target = chosen != null ? chosen : proposed;
    if (target == null || kind == null) {
      return b.build();
    }

    List<DockerApi.Container> here = new ArrayList<>(in(running, target));
    here.sort(Comparator.comparing((DockerApi.Container c) -> !looksLike(kind, c)).thenComparing(
        DockerApi.Container::name));
    List<DockerApi.Container> likely = here.stream().filter(c -> looksLike(kind, c)).toList();
    Map<String, Suggestions.Option> hosts = new LinkedHashMap<>();
    for (DockerApi.Container c : here) {
      String detail = detail(c);
      for (String name : names(c)) {
        String value = kind.url() ? kind.scheme() + "://" + name + ":" + port(kind, c) : name;
        hosts.putIfAbsent(value, new Suggestions.Option(value, value, detail));
      }
    }
    String hostPointer = kind.url() ? "/url" : "/connection/host";
    String hostValue = null;
    if (likely.size() == 1) {
      String name = names(likely.get(0)).get(0);
      hostValue = kind.url() ? kind.scheme() + "://" + name + ":" + port(kind, likely.get(0)) : name;
    }
    if (hostValue != null) {
      b.value(hostPointer, source, hostValue, cap(new ArrayList<>(hosts.values())));
    } else {
      b.options(hostPointer, source, cap(new ArrayList<>(hosts.values())));
    }
    if (!kind.url()) {
      Map<Integer, Suggestions.Option> ports = new LinkedHashMap<>();
      for (DockerApi.Container c : likely.isEmpty() ? here : likely) {
        for (int p : c.tcpPorts()) {
          ports.putIfAbsent(p, new Suggestions.Option(Integer.toString(p), Integer.toString(p), "Exposed by "
              + c.name()));
        }
      }
      if (!ports.isEmpty()) {
        Integer portValue = likely.size() == 1 ? port(kind, likely.get(0)) : null;
        if (portValue != null && ports.containsKey(portValue)) {
          b.value("/connection/port", source, portValue.toString(), cap(new ArrayList<>(ports.values())));
        } else {
          b.options("/connection/port", source, cap(new ArrayList<>(ports.values())));
        }
      }
    }
    return b.build();
  }

  /** The server's name as the form holds it, Host or the URL's host, lower case; {@code ""} while there is none. */
  private static String hostOf(ConnectionConfig cfg, Kind kind) {
    tools.jackson.databind.JsonNode c = cfg.config();
    if (c == null) {
      return "";
    }
    if (!kind.url()) {
      return SshTunnels.normalize(c.path("connection").path("host").asString(""));
    }
    // By hand: java.net.URI gives no host for a name with an underscore, which Docker's names may have.
    String rest = c.path("url").asString("").strip().replaceFirst("^[A-Za-z][A-Za-z0-9+.-]*://", "");
    int end = rest.length();
    for (char stop : new char[] {'/', '?', '#'}) {
      int at = rest.indexOf(stop);
      if (at >= 0) {
        end = Math.min(end, at);
      }
    }
    String authority = rest.substring(0, end);
    authority = authority.substring(authority.lastIndexOf('@') + 1);
    if (authority.startsWith("[")) {
      int close = authority.indexOf(']');
      return close > 0 ? SshTunnels.normalize(authority.substring(1, close)) : "";
    }
    int colon = authority.lastIndexOf(':');
    return SshTunnels.normalize(colon >= 0 ? authority.substring(0, colon) : authority);
  }

  /** The names a container answers to in its networks: its Compose service first, then its name. */
  private static List<String> names(DockerApi.Container c) {
    Set<String> out = new LinkedHashSet<>();
    if (!c.oneOff() && !c.service().isEmpty()) {
      out.add(c.service());
    }
    out.add(c.name());
    return new ArrayList<>(out);
  }

  /** {@code shop-db-1 · postgres:16 · Up 3 days (healthy)}. */
  private static String detail(DockerApi.Container c) {
    return c.name() + (c.image().isEmpty() ? "" : " · " + c.image()) + (c.status().isEmpty() ? "" : " · "
        + c.status());
  }

  /** The connector's usual port when the container exposes it, else the container's first, else the usual one. */
  private static int port(Kind kind, DockerApi.Container c) {
    if (c.tcpPorts().isEmpty() || c.tcpPorts().contains(kind.port())) {
      return kind.port();
    }
    return c.tcpPorts().get(0);
  }

  private static List<DockerApi.Container> in(List<DockerApi.Container> running, DockerApi.Network n) {
    return running.stream().filter(c -> c.networks().containsKey(n.name())).toList();
  }

  private static boolean likely(Kind kind, List<DockerApi.Container> containers) {
    return kind != null && containers.stream().anyMatch(c -> looksLike(kind, c));
  }

  /** Whether {@code c} looks like this connector's server: one of its images, or its usual port exposed. */
  static boolean looksLike(Kind kind, DockerApi.Container c) {
    String repo = repository(c.image());
    String last = repo.substring(repo.lastIndexOf('/') + 1);
    for (String image : kind.images()) {
      if (repo.equals(image) || repo.endsWith("/" + image) || (!image.contains("/") && last.equals(image))) {
        return true;
      }
    }
    return c.tcpPorts().contains(kind.port());
  }

  /** {@code mysql} of {@code docker.io/library/mysql:8.4}, {@code bitnami/redis} of {@code bitnami/redis:7}. */
  static String repository(String image) {
    String s = image.toLowerCase(Locale.ROOT).strip();
    int slash = s.lastIndexOf('/');
    int colon = s.lastIndexOf(':');
    if (colon > slash) {
      s = s.substring(0, colon);
    }
    if (s.startsWith("docker.io/")) {
      s = s.substring("docker.io/".length());
    }
    if (s.startsWith("library/")) {
      s = s.substring("library/".length());
    }
    return s;
  }

  private static List<Suggestions.Option> cap(List<Suggestions.Option> options) {
    return options.size() > Suggestions.MAX_OPTIONS ? options.subList(0, Suggestions.MAX_OPTIONS) : options;
  }

  private static Duration left(long deadline) {
    return Duration.ofNanos(Math.max(deadline - System.nanoTime(), 1_000_000));
  }
}
