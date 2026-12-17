package com.gaterook.connectors.ssh.testing;

import com.gaterook.connectors.ssh.MinaSecurity;
import java.io.IOException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.sshd.client.future.DefaultOpenFuture;
import org.apache.sshd.client.future.OpenFuture;
import org.apache.sshd.common.SshConstants;
import org.apache.sshd.common.channel.exception.SshChannelOpenException;
import org.apache.sshd.common.channel.Channel;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionListener;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.common.util.threads.ThreadUtils;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSessionFactory;
import org.apache.sshd.server.forward.AcceptAllForwardingFilter;
import org.apache.sshd.server.forward.RejectAllForwardingFilter;
import org.apache.sshd.server.forward.TcpForwardingFilter;
import org.apache.sshd.server.forward.TcpipServerChannel;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * An in-process SSH server for the SSH tunnel tests of every database connector (docs/ssh-tunnels.md): password and
 * public key sign-in, {@code direct-tcpip} channels and nothing else (no shell, no exec), an Ed25519 host key. With a
 * {@link FakeDocker} it also runs Docker mode's two commands on exec channels, and nothing else.
 *
 * <p>It records every target a client asks for, and resolves names of its own ({@link #map}): a connection whose host
 * is {@code db.tunnel.test} only works through the tunnel, because nothing but this server knows the name. That is how
 * the tests show the database's host is resolved by the SSH server, not by GateRook.
 */
public final class TunnelSshd implements AutoCloseable {

  public static final String USER = "tunnel";
  public static final String PASSWORD = "tunnel-pw-0001";
  /** A name only this server resolves (to 127.0.0.1 unless {@link #map} says otherwise). */
  public static final String NAME = "db.tunnel.test";

  private final SshServer server;
  private final KeyPair hostKey;
  private final Map<String, String> names = new ConcurrentHashMap<>();
  private final Set<String> refused = ConcurrentHashMap.newKeySet();
  private final List<String> requests = new CopyOnWriteArrayList<>();
  private final AtomicInteger sessions = new AtomicInteger();
  private final AtomicInteger passwordSignIns = new AtomicInteger();
  public final Set<PublicKey> authorizedKeys = ConcurrentHashMap.newKeySet();

  private TunnelSshd(SshServer server, KeyPair hostKey) {
    this.server = server;
    this.hostKey = hostKey;
  }

  /** A server that forwards. */
  public static TunnelSshd start() throws Exception {
    return start(true);
  }

  /** @param forwarding {@code false}: every channel is refused as sshd's {@code AllowTcpForwarding no} does */
  public static TunnelSshd start(boolean forwarding) throws Exception {
    return start(forwarding, null);
  }

  /** A server that forwards and runs {@code docker}'s commands on exec channels (Docker mode). */
  public static TunnelSshd start(FakeDocker docker) throws Exception {
    return start(true, docker);
  }

  private static TunnelSshd start(boolean forwarding, FakeDocker docker) throws Exception {
    MinaSecurity.install();
    KeyPair hostKey = KeyUtils.generateKeyPair(KeyPairProvider.SSH_ED25519, 256);
    SshServer s = SshServer.setUpDefaultServer();
    TunnelSshd sshd = new TunnelSshd(s, hostKey);
    sshd.names.put(NAME, "127.0.0.1");
    s.setHost("127.0.0.1");
    s.setPort(0);
    s.setKeyPairProvider(KeyPairProvider.wrap(hostKey));
    s.setPasswordAuthenticator((user, password, session) -> {
      boolean ok = USER.equals(user) && PASSWORD.equals(password);
      if (ok) {
        sshd.passwordSignIns.incrementAndGet();
      }
      return ok;
    });
    s.setPublickeyAuthenticator((user, key, session) -> USER.equals(user)
        && sshd.authorizedKeys.stream().anyMatch(k -> KeyUtils.compareKeys(k, key)));
    TcpipServerChannel.TcpipFactory tcpip = new TcpipServerChannel.TcpipFactory(TcpForwardingFilter.Type.Direct) {
      @Override
      public Channel createChannel(Session session) {
        return sshd.new Mapping(getType());
      }
    };
    if (docker == null) {
      s.setChannelFactories(List.of(tcpip));
    } else {
      s.setChannelFactories(List.of(tcpip, ChannelSessionFactory.INSTANCE));
      s.setCommandFactory((channel, command) -> docker.command(command));
    }
    s.setForwardingFilter(forwarding ? AcceptAllForwardingFilter.INSTANCE : RejectAllForwardingFilter.INSTANCE);
    s.addSessionListener(new SessionListener() {
      @Override
      public void sessionCreated(Session session) {
        sshd.sessions.incrementAndGet();
      }
    });
    s.start();
    return sshd;
  }

  public int port() {
    return server.getPort();
  }

  /** The host key as Test connection pins it ({@code ssh-ed25519 AAAA…}). */
  public String hostKeyLine() {
    return PublicKeyEntry.toString(hostKey.getPublic());
  }

  /** {@code name} resolves to {@code address} here, and nowhere else. */
  public TunnelSshd map(String name, String address) {
    names.put(name, address);
    return this;
  }

  /** A channel to {@code name} fails as one to an address nothing listens on does ("connect failed"). */
  public TunnelSshd refuse(String name) {
    refused.add(name);
    return this;
  }

  /** {@code host:port} of every channel a client asked for, as it asked. */
  public List<String> requests() {
    return List.copyOf(requests);
  }

  /** SSH connections so far. */
  public int sessions() {
    return sessions.get();
  }

  public int passwordSignIns() {
    return passwordSignIns.get();
  }

  /**
   * The {@code sshTunnel} section of a connection through this server: the user and password sign-in, the host key
   * pinned when {@code pinned}.
   */
  public ObjectNode section(boolean pinned) {
    ObjectNode t = JsonNodeFactory.instance.objectNode();
    t.put("host", "127.0.0.1").put("port", port()).put("username", USER);
    t.putObject("credentials").put("method", "password");
    if (pinned) {
      t.putObject("hostKeys").putArray("pinned").add(hostKeyLine());
    }
    return t;
  }

  @Override
  public void close() throws IOException {
    server.stop(true);
  }

  /** {@code direct-tcpip} with this server's own names: what the client asked for is recorded, then resolved here. */
  private final class Mapping extends TcpipServerChannel {
    Mapping(TcpForwardingFilter.Type type) {
      super(type, ThreadUtils.noClose(null));
    }

    @Override
    protected OpenFuture doInit(Buffer buffer) {
      String host = buffer.getString();
      int port = buffer.getInt();
      String originator = buffer.getString();
      int originatorPort = buffer.getInt();
      requests.add((host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port);
      if (refused.contains(host)) {
        DefaultOpenFuture f = new DefaultOpenFuture(host, null);
        f.setException(new SshChannelOpenException(getChannelId(), SshConstants.SSH_OPEN_CONNECT_FAILED,
            "Connection refused"));
        return f;
      }
      Buffer mapped = new ByteArrayBuffer();
      mapped.putString(names.getOrDefault(host, host));
      mapped.putUInt(port);
      mapped.putString(originator);
      mapped.putUInt(originatorPort);
      return super.doInit(mapped);
    }
  }
}
