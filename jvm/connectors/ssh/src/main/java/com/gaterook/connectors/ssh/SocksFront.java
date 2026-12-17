package com.gaterook.connectors.ssh;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The SOCKS5 proxy of a route (RFC 1928) for a driver that can only use a proxy, MongoDB's: a listener on loopback that
 * asks every client for a user name and a password made for this route (RFC 1929, 128 and 256 random bits, compared in
 * constant time), takes only CONNECT, and opens what the client asks for as a channel of the route's SSH session. A
 * name goes to the SSH server as it is, so the SSH server resolves it: the members a replica set names are reached
 * the way the seed was. The egress guard's fixed list is refused before the SSH server is asked
 * ({@link SshTunnels.Route#openChannel}).
 *
 * <p>Another program on this computer can find the port, but without the password it gets nothing: a client that
 * offers no user name and password is answered "no acceptable method" and the connection closes. Each connection
 * has a virtual thread per direction; the listener closes with the route.
 */
final class SocksFront implements AutoCloseable {

  /** The time a client has for the greeting, the sign-in and its request. */
  static final int HANDSHAKE_TIMEOUT_MS = 10_000;
  /** The time the SSH server has to connect to what the client asked for. */
  static final int CONNECT_TIMEOUT_MS = 10_000;

  private static final int VERSION = 5;
  private static final int AUTH_VERSION = 1;
  private static final int NO_AUTH = 0;
  private static final int USER_PASSWORD = 2;
  private static final int NO_ACCEPTABLE = 0xff;
  private static final int CONNECT = 1;
  private static final int IPV4 = 1;
  private static final int DOMAIN = 3;
  private static final int IPV6 = 4;
  private static final int SUCCEEDED = 0;
  private static final int GENERAL_FAILURE = 1;
  private static final int NOT_ALLOWED = 2;
  private static final int HOST_UNREACHABLE = 4;
  private static final int REFUSED = 5;
  private static final int COMMAND_NOT_SUPPORTED = 7;
  private static final int ADDRESS_NOT_SUPPORTED = 8;

  private static final SecureRandom RANDOM = new SecureRandom();

  private final SshTunnels.Route route;
  /** A window's one target, or {@code null}: what the client asks for, through the route. */
  private final SshTunnels.Dialer pinned;
  private final ServerSocket server;
  private final String username;
  private final String password;
  private final byte[] usernameBytes;
  private final byte[] passwordBytes;
  private final Set<Socket> open = ConcurrentHashMap.newKeySet();
  private volatile boolean closed;

  /** The route's proxy: a user name and password of its own, any target the route may reach. */
  SocksFront(SshTunnels.Route route) throws IOException {
    this(route, null);
  }

  /**
   * A window ({@link SshTunnels.Dialer#window}) when {@code pinned} isn't {@code null}: for a driver whose SOCKS
   * client can't send a password of its own (Oracle's asks the JVM-wide {@code Authenticator}), one client without
   * a password, to {@code pinned}'s target only, then the listener closes. The connection it took lives on.
   */
  SocksFront(SshTunnels.Route route, SshTunnels.Dialer pinned) throws IOException {
    this.route = route;
    this.pinned = pinned;
    byte[] u = new byte[16];
    byte[] p = new byte[32];
    RANDOM.nextBytes(u);
    RANDOM.nextBytes(p);
    this.username = "gw-" + HexFormat.of().formatHex(u);
    this.password = Base64.getUrlEncoder().withoutPadding().encodeToString(p);
    this.usernameBytes = username.getBytes(StandardCharsets.US_ASCII);
    this.passwordBytes = password.getBytes(StandardCharsets.US_ASCII);
    this.server = new ServerSocket(0, pinned == null ? 50 : 1, InetAddress.getLoopbackAddress());
    Thread.ofVirtual().name("gw-ssh-tunnel-socks-" + server.getLocalPort()).start(this::accept);
  }

  /** The window's listener: {@code 127.0.0.1} and its port. */
  int port() {
    return server.getLocalPort();
  }

  SshTunnels.Socks socks() {
    return new SshTunnels.Socks(InetAddress.getLoopbackAddress().getHostAddress(), server.getLocalPort(), username,
        password);
  }

  private void accept() {
    while (!closed) {
      Socket client;
      try {
        client = server.accept();
      } catch (IOException e) {
        if (closed) {
          return;
        }
        continue;
      }
      if (closed) {
        closeQuietly(client);
        return;
      }
      if (pinned != null) {
        // A window takes one client: nobody can join the driver's connection on this port afterwards.
        stopListening();
      }
      open.add(client);
      Thread.ofVirtual().name("gw-ssh-tunnel-socks-client").start(() -> serve(client));
    }
  }

  /** No new client; the connections already made go on. */
  void stopListening() {
    closed = true;
    try {
      server.close();
    } catch (IOException ignored) {
      // Already closed.
    }
  }

  private void serve(Socket client) {
    Socket upstream = null;
    try {
      client.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
      client.setTcpNoDelay(true);
      DataInputStream in = new DataInputStream(client.getInputStream());
      OutputStream out = client.getOutputStream();
      if (pinned != null ? !greetWindow(in, out) : !greet(in, out) || !signIn(in, out)) {
        return;
      }
      int version = in.readUnsignedByte();
      int command = in.readUnsignedByte();
      in.readUnsignedByte(); // reserved
      int type = in.readUnsignedByte();
      if (version != VERSION) {
        return;
      }
      String host;
      switch (type) {
        case IPV4 -> host = InetAddress.getByAddress(in.readNBytes(4)).getHostAddress();
        case IPV6 -> host = InetAddress.getByAddress(in.readNBytes(16)).getHostAddress();
        case DOMAIN -> {
          int length = in.readUnsignedByte();
          byte[] name = in.readNBytes(length);
          if (name.length != length) {
            throw new EOFException();
          }
          host = new String(name, StandardCharsets.US_ASCII);
        }
        default -> {
          reply(out, ADDRESS_NOT_SUPPORTED);
          return;
        }
      }
      int port = in.readUnsignedShort();
      if (command != CONNECT) {
        reply(out, COMMAND_NOT_SUPPORTED);
        return;
      }
      if (port < 1 || host.isEmpty() || host.chars().anyMatch(c -> c <= ' ' || c == 0x7f)) {
        reply(out, NOT_ALLOWED);
        return;
      }
      try {
        if (pinned != null) {
          pinned.check(host, port);
          upstream = pinned.connect(CONNECT_TIMEOUT_MS);
        } else {
          upstream = route.connect(host, port, CONNECT_TIMEOUT_MS);
        }
      } catch (SshTunnels.TunnelException e) {
        reply(out, switch (e.code()) {
          case "ssh-tunnel.blocked", "ssh-tunnel.forwarding" -> NOT_ALLOWED;
          case "ssh-tunnel.target" -> REFUSED;
          // Docker mode: no container answers to the name, or several do. The route keeps why (lastFailure).
          case "ssh-tunnel.docker-name", "ssh-tunnel.docker-ambiguous", "ssh-tunnel.docker-address" ->
              HOST_UNREACHABLE;
          default -> GENERAL_FAILURE;
        });
        return;
      } catch (SocketTimeoutException e) {
        reply(out, HOST_UNREACHABLE);
        return;
      } catch (IOException e) {
        reply(out, GENERAL_FAILURE);
        return;
      }
      open.add(upstream);
      reply(out, SUCCEEDED);
      client.setSoTimeout(0);
      Socket from = upstream;
      Thread up = Thread.ofVirtual().name("gw-ssh-tunnel-socks-up").start(() -> pump(client, from));
      pump(from, client);
      up.join();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (IOException | RuntimeException ignored) {
      // A client that went away or spoke something else: its connection just closes.
    } finally {
      closeQuietly(client);
      open.remove(client);
      if (upstream != null) {
        closeQuietly(upstream);
        open.remove(upstream);
      }
    }
  }

  /** The client's methods: only a user name and password is acceptable. */
  private static boolean greet(DataInputStream in, OutputStream out) throws IOException {
    if (in.readUnsignedByte() != VERSION) {
      return false;
    }
    int count = in.readUnsignedByte();
    byte[] methods = in.readNBytes(count);
    if (methods.length != count) {
      throw new EOFException();
    }
    for (byte m : methods) {
      if ((m & 0xff) == USER_PASSWORD) {
        out.write(new byte[] {VERSION, USER_PASSWORD});
        out.flush();
        return true;
      }
    }
    out.write(new byte[] {VERSION, (byte) NO_ACCEPTABLE});
    out.flush();
    return false;
  }

  /** A window's client: no password, as its driver can send none of its own. */
  private static boolean greetWindow(DataInputStream in, OutputStream out) throws IOException {
    if (in.readUnsignedByte() != VERSION) {
      return false;
    }
    int count = in.readUnsignedByte();
    byte[] methods = in.readNBytes(count);
    if (methods.length != count) {
      throw new EOFException();
    }
    for (byte m : methods) {
      if (m == NO_AUTH) {
        out.write(new byte[] {VERSION, NO_AUTH});
        out.flush();
        return true;
      }
    }
    out.write(new byte[] {VERSION, (byte) NO_ACCEPTABLE});
    out.flush();
    return false;
  }

  /** RFC 1929: the route's own user name and password, compared in constant time. */
  private boolean signIn(DataInputStream in, OutputStream out) throws IOException {
    if (in.readUnsignedByte() != AUTH_VERSION) {
      return false;
    }
    byte[] user = in.readNBytes(in.readUnsignedByte());
    byte[] pass = in.readNBytes(in.readUnsignedByte());
    boolean ok = MessageDigest.isEqual(user, usernameBytes) & MessageDigest.isEqual(pass, passwordBytes);
    java.util.Arrays.fill(pass, (byte) 0);
    out.write(new byte[] {AUTH_VERSION, (byte) (ok ? 0 : 1)});
    out.flush();
    return ok;
  }

  private static void reply(OutputStream out, int status) throws IOException {
    out.write(new byte[] {VERSION, (byte) status, 0, IPV4, 0, 0, 0, 0, 0, 0});
    out.flush();
  }

  /** Copies until either side ends, then ends both. */
  private static void pump(Socket from, Socket to) {
    byte[] buffer = new byte[16 * 1024];
    try {
      InputStream in = from.getInputStream();
      OutputStream out = to.getOutputStream();
      int n;
      while ((n = in.read(buffer)) >= 0) {
        out.write(buffer, 0, n);
        out.flush();
      }
    } catch (IOException ignored) {
      // One side closed or broke.
    } finally {
      closeQuietly(from);
      closeQuietly(to);
    }
  }

  @Override
  public void close() {
    closed = true;
    try {
      server.close();
    } catch (IOException ignored) {
      // Already closed.
    }
    for (Socket s : open) {
      closeQuietly(s);
    }
    open.clear();
  }

  private static void closeQuietly(Socket s) {
    try {
      s.close();
    } catch (IOException ignored) {
      // Nothing to do.
    }
  }

  @Override
  public String toString() {
    try {
      return "SocksFront[127.0.0.1:" + server.getLocalPort() + " via " + route.address() + "]";
    } catch (RuntimeException e) {
      return "SocksFront";
    }
  }
}
