package com.gaterook.connectors.ssh;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The HTTP proxy of a route for a {@code java.net.http} client ({@link SshTunnels.Route#httpProxy}), which has no
 * socket factory to hand: a listener on loopback for one target, {@code host:port} of the connection's base URL.
 *
 * <ul>
 *   <li>{@code https}: the client asks {@code CONNECT host:port}; the proxy opens a channel and copies bytes both ways.
 *       TLS stays the client's, end to end with the database, its trust and host name check unchanged.</li>
 *   <li>{@code http}: the client sends its request in absolute form; the proxy forwards that one request in origin
 *       form with {@code Connection: close} (its body by its {@code Content-Length} or chunks), answers with the
 *       response marked {@code Connection: close}, and ends. The client opens a new connection for its next request:
 *       the proxy never reads a second request on a connection, so nothing it can't frame reaches the database.</li>
 * </ul>
 *
 * <p>Every request must carry {@code Proxy-Authorization: Bearer <token>}, 256 random bits made for this proxy and
 * compared in constant time; the proxy removes it before the request goes on. The JDK sends a user-set
 * {@code Proxy-Authorization} with CONNECT unless its scheme is disabled for tunnels, which Basic is by default and
 * Bearer is not. Any other target is refused with 403, so the proxy can't be pointed elsewhere.
 */
final class HttpProxyFront implements AutoCloseable {

  static final int HEAD_TIMEOUT_MS = 10_000;
  static final int CONNECT_TIMEOUT_MS = 10_000;
  /** Request and response heads larger than this aren't a database's API. */
  static final int MAX_HEAD = 64 * 1024;

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final byte[] CRLF = {'\r', '\n'};
  /** Hop-by-hop headers (RFC 9110 §7.6.1) and the proxy's own: never forwarded. */
  private static final Set<String> HOP_BY_HOP = Set.of("connection", "keep-alive", "proxy-connection",
      "proxy-authorization", "proxy-authenticate", "te", "upgrade");

  private final SshTunnels.Dialer dialer;
  private final ServerSocket server;
  private final String authorization;
  private final byte[] authorizationBytes;
  private final Set<Socket> open = ConcurrentHashMap.newKeySet();
  private volatile boolean closed;

  HttpProxyFront(SshTunnels.Dialer dialer) throws IOException {
    this.dialer = dialer;
    byte[] token = new byte[32];
    RANDOM.nextBytes(token);
    this.authorization = "Bearer " + Base64.getUrlEncoder().withoutPadding().encodeToString(token);
    this.authorizationBytes = authorization.getBytes(StandardCharsets.US_ASCII);
    this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    Thread.ofVirtual().name("gw-ssh-tunnel-http-" + server.getLocalPort()).start(this::accept);
  }

  SshTunnels.HttpProxy proxy() {
    return new SshTunnels.HttpProxy(ProxySelector.of(new InetSocketAddress(InetAddress.getLoopbackAddress(),
        server.getLocalPort())), authorization);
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
      open.add(client);
      Thread.ofVirtual().name("gw-ssh-tunnel-http-client").start(() -> serve(client));
    }
  }

  private void serve(Socket client) {
    Socket upstream = null;
    try {
      client.setSoTimeout(HEAD_TIMEOUT_MS);
      client.setTcpNoDelay(true);
      InputStream in = new BufferedInputStream(client.getInputStream());
      OutputStream out = client.getOutputStream();
      Head head = Head.read(in);
      if (head == null) {
        return;
      }
      String[] line = head.first.split(" ", -1);
      if (line.length != 3 || !line[2].startsWith("HTTP/1.")) {
        answer(out, 400, "Bad Request");
        return;
      }
      if (!authorized(head)) {
        out.write(("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Bearer realm=\"gaterook\"\r\n"
            + "Content-Length: 0\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        return;
      }
      String method = line[0];
      if ("CONNECT".equals(method)) {
        Authority a = Authority.parse(line[1], -1);
        if (a == null || !targets(a)) {
          answer(out, 403, "Forbidden");
          return;
        }
        upstream = dial(out);
        if (upstream == null) {
          return;
        }
        open.add(upstream);
        out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
        client.setSoTimeout(0);
        Socket from = upstream;
        Thread up = Thread.ofVirtual().name("gw-ssh-tunnel-http-up").start(() -> pump(in, from, true));
        pump(from.getInputStream(), client, false);
        up.join();
        return;
      }
      String target = line[1];
      if (!target.regionMatches(true, 0, "http://", 0, 7)) {
        answer(out, 400, "Bad Request");
        return;
      }
      int pathAt = target.indexOf('/', 7);
      int queryAt = target.indexOf('?', 7);
      int end = pathAt < 0 ? (queryAt < 0 ? target.length() : queryAt) : (queryAt < 0 ? pathAt : Math.min(pathAt,
          queryAt));
      Authority a = Authority.parse(target.substring(7, end), 80);
      if (a == null || !targets(a)) {
        answer(out, 403, "Forbidden");
        return;
      }
      String origin = end >= target.length() ? "/" : target.charAt(end) == '?' ? "/" + target.substring(end)
          : target.substring(end);
      upstream = dial(out);
      if (upstream == null) {
        return;
      }
      open.add(upstream);
      OutputStream up = upstream.getOutputStream();
      ByteArrayOutputStream request = new ByteArrayOutputStream();
      request.write((method + " " + origin + " " + line[2]).getBytes(StandardCharsets.ISO_8859_1));
      request.write(CRLF);
      for (String h : head.forwarded()) {
        request.write(h.getBytes(StandardCharsets.ISO_8859_1));
        request.write(CRLF);
      }
      request.write("Connection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      up.write(request.toByteArray());
      up.flush();
      client.setSoTimeout(0);
      // The body, framed as the client framed it; then nothing more of this connection is read.
      Body.copy(head, in, up);
      response(new BufferedInputStream(upstream.getInputStream()), out);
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

  /** A channel to the target; a failure is answered 502 or 504 and {@code null}. */
  private Socket dial(OutputStream out) throws IOException {
    try {
      return dialer.connect(CONNECT_TIMEOUT_MS);
    } catch (SocketTimeoutException e) {
      answer(out, 504, "Gateway Timeout");
    } catch (IOException e) {
      answer(out, 502, "Bad Gateway");
    }
    return null;
  }

  private boolean targets(Authority a) {
    try {
      dialer.check(a.host(), a.port());
      return true;
    } catch (SshTunnels.TunnelException e) {
      return false;
    }
  }

  private boolean authorized(Head head) {
    boolean ok = false;
    int seen = 0;
    for (String h : head.headers) {
      int colon = h.indexOf(':');
      if (colon > 0 && h.substring(0, colon).strip().equalsIgnoreCase("Proxy-Authorization")) {
        seen++;
        ok = MessageDigest.isEqual(h.substring(colon + 1).strip().getBytes(StandardCharsets.ISO_8859_1),
            authorizationBytes);
      }
    }
    return seen == 1 && ok;
  }

  /** The response head with {@code Connection: close}, then the rest as it comes; 1xx heads pass as they are. */
  private static void response(InputStream from, OutputStream to) throws IOException {
    while (true) {
      Head head = Head.read(from);
      if (head == null) {
        return;
      }
      String[] status = head.first.split(" ", 3);
      boolean interim = status.length >= 2 && status[1].length() == 3 && status[1].charAt(0) == '1'
          && !"101".equals(status[1]);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.write(head.first.getBytes(StandardCharsets.ISO_8859_1));
      out.write(CRLF);
      for (String h : interim ? head.headers : head.forwarded()) {
        out.write(h.getBytes(StandardCharsets.ISO_8859_1));
        out.write(CRLF);
      }
      if (!interim) {
        out.write("Connection: close\r\n".getBytes(StandardCharsets.US_ASCII));
      }
      out.write(CRLF);
      to.write(out.toByteArray());
      to.flush();
      if (!interim) {
        break;
      }
    }
    byte[] buffer = new byte[16 * 1024];
    int n;
    while ((n = from.read(buffer)) >= 0) {
      to.write(buffer, 0, n);
      to.flush();
    }
  }

  private static void answer(OutputStream out, int code, String reason) throws IOException {
    out.write(("HTTP/1.1 " + code + " " + reason + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .getBytes(StandardCharsets.US_ASCII));
    out.flush();
  }

  /** Copies until either side ends, then ends both: a CONNECT tunnel's bytes. */
  private static void pump(InputStream in, Socket to, boolean toUpstream) {
    byte[] buffer = new byte[16 * 1024];
    try {
      OutputStream out = to.getOutputStream();
      int n;
      while ((n = in.read(buffer)) >= 0) {
        out.write(buffer, 0, n);
        out.flush();
      }
    } catch (IOException ignored) {
      // One side closed or broke.
    } finally {
      closeQuietly(to);
      if (!toUpstream) {
        try {
          in.close();
        } catch (IOException ignored) {
          // Already closed.
        }
      }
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

  /** {@code host:port} of a request line; {@code null} when it isn't one. */
  record Authority(String host, int port) {
    static Authority parse(String text, int defaultPort) {
      if (text == null || text.isEmpty() || text.indexOf('@') >= 0) {
        return null;
      }
      String host;
      String port = null;
      if (text.startsWith("[")) {
        int close = text.indexOf(']');
        if (close < 0) {
          return null;
        }
        host = text.substring(1, close);
        if (close + 1 < text.length()) {
          if (text.charAt(close + 1) != ':') {
            return null;
          }
          port = text.substring(close + 2);
        }
      } else {
        int colon = text.lastIndexOf(':');
        host = colon < 0 ? text : text.substring(0, colon);
        port = colon < 0 ? null : text.substring(colon + 1);
      }
      int p = defaultPort;
      if (port != null) {
        if (!port.matches("\\d{1,5}")) {
          return null;
        }
        p = Integer.parseInt(port);
      }
      if (host.isEmpty() || p < 1 || p > 65535) {
        return null;
      }
      return new Authority(host, p);
    }
  }

  /** A request or response head: its first line and header lines, read up to the empty line. */
  static final class Head {
    final String first;
    final List<String> headers;

    private Head(String first, List<String> headers) {
      this.first = first;
      this.headers = headers;
    }

    /** {@code null} when the peer closed before sending anything. */
    static Head read(InputStream in) throws IOException {
      List<String> lines = new ArrayList<>();
      ByteArrayOutputStream line = new ByteArrayOutputStream();
      int total = 0;
      boolean any = false;
      while (true) {
        int b = in.read();
        if (b < 0) {
          if (!any) {
            return null;
          }
          throw new EOFException("The head ended early");
        }
        any = true;
        if (++total > MAX_HEAD) {
          throw new IOException("The head is too large");
        }
        if (b == '\n') {
          byte[] bytes = line.toByteArray();
          int length = bytes.length > 0 && bytes[bytes.length - 1] == '\r' ? bytes.length - 1 : bytes.length;
          String text = new String(bytes, 0, length, StandardCharsets.ISO_8859_1);
          line.reset();
          if (text.isEmpty()) {
            if (lines.isEmpty()) {
              continue; // a stray empty line before the request line (RFC 9112 §2.2)
            }
            return new Head(lines.getFirst(), List.copyOf(lines.subList(1, lines.size())));
          }
          if (text.chars().anyMatch(c -> c == 0 || (c < ' ' && c != '\t'))) {
            throw new IOException("A control character in the head");
          }
          lines.add(text);
        } else {
          line.write(b);
        }
      }
    }

    /** The headers that go on: without the hop-by-hop ones and those {@code Connection} names. */
    List<String> forwarded() {
      Set<String> drop = new HashSet<>(HOP_BY_HOP);
      for (String h : headers) {
        int colon = h.indexOf(':');
        if (colon > 0 && h.substring(0, colon).strip().equalsIgnoreCase("Connection")) {
          for (String name : h.substring(colon + 1).split(",")) {
            drop.add(name.strip().toLowerCase(Locale.ROOT));
          }
        }
      }
      // The body is copied as it is framed, so its framing headers stay whatever Connection says.
      drop.remove("transfer-encoding");
      drop.remove("content-length");
      List<String> out = new ArrayList<>();
      for (String h : headers) {
        int colon = h.indexOf(':');
        String name = colon > 0 ? h.substring(0, colon).strip().toLowerCase(Locale.ROOT) : "";
        if (!name.isEmpty() && !drop.contains(name)) {
          out.add(h);
        }
      }
      return out;
    }

    String header(String name) {
      String found = null;
      for (String h : headers) {
        int colon = h.indexOf(':');
        if (colon > 0 && h.substring(0, colon).strip().equalsIgnoreCase(name)) {
          if (found != null) {
            throw new IllegalArgumentException("Repeated " + name);
          }
          found = h.substring(colon + 1).strip();
        }
      }
      return found;
    }
  }

  /** A request body, framed by {@code Content-Length} or chunked transfer coding (RFC 9112 §6, §7.1). */
  static final class Body {
    private Body() {}

    static void copy(Head head, InputStream in, OutputStream out) throws IOException {
      String chunked = head.header("Transfer-Encoding");
      String length = head.header("Content-Length");
      if (chunked != null && length != null) {
        throw new IOException("Both Content-Length and Transfer-Encoding");
      }
      if (chunked != null) {
        if (!"chunked".equalsIgnoreCase(chunked)) {
          throw new IOException("Unsupported transfer coding");
        }
        chunks(in, out);
      } else if (length != null) {
        if (!length.matches("\\d{1,18}")) {
          throw new IOException("Bad Content-Length");
        }
        exactly(in, out, Long.parseLong(length));
      }
      out.flush();
    }

    private static void exactly(InputStream in, OutputStream out, long count) throws IOException {
      byte[] buffer = new byte[16 * 1024];
      long left = count;
      while (left > 0) {
        int n = in.read(buffer, 0, (int) Math.min(buffer.length, left));
        if (n < 0) {
          throw new EOFException("The body ended early");
        }
        out.write(buffer, 0, n);
        left -= n;
      }
    }

    private static void chunks(InputStream in, OutputStream out) throws IOException {
      while (true) {
        String size = line(in);
        out.write(size.getBytes(StandardCharsets.ISO_8859_1));
        out.write(CRLF);
        int semicolon = size.indexOf(';');
        String hex = (semicolon < 0 ? size : size.substring(0, semicolon)).strip();
        if (!hex.matches("[0-9A-Fa-f]{1,15}")) {
          throw new IOException("Bad chunk size");
        }
        long n = Long.parseLong(hex, 16);
        if (n == 0) {
          // Trailers, then the empty line.
          String trailer;
          do {
            trailer = line(in);
            out.write(trailer.getBytes(StandardCharsets.ISO_8859_1));
            out.write(CRLF);
          } while (!trailer.isEmpty());
          return;
        }
        exactly(in, out, n);
        if (!line(in).isEmpty()) {
          throw new IOException("A chunk didn't end with CRLF");
        }
        out.write(CRLF);
      }
    }

    private static String line(InputStream in) throws IOException {
      ByteArrayOutputStream b = new ByteArrayOutputStream();
      while (true) {
        int c = in.read();
        if (c < 0) {
          throw new EOFException("The body ended early");
        }
        if (c == '\n') {
          byte[] bytes = b.toByteArray();
          int length = bytes.length > 0 && bytes[bytes.length - 1] == '\r' ? bytes.length - 1 : bytes.length;
          return new String(bytes, 0, length, StandardCharsets.ISO_8859_1);
        }
        if (b.size() > 8 * 1024) {
          throw new IOException("A chunk line is too long");
        }
        b.write(c);
      }
    }
  }
}
