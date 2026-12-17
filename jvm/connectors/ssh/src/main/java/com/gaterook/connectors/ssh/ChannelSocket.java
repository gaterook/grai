package com.gaterook.connectors.ssh;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketOption;
import java.net.SocketTimeoutException;
import java.nio.channels.SocketChannel;
import java.util.Set;
import java.util.function.UnaryOperator;
import org.apache.sshd.client.channel.ChannelDirectTcpip;
import org.apache.sshd.common.channel.ChannelPipedInputStream;

/**
 * A TCP connection a database driver uses, carried by one SSH {@code direct-tcpip} channel of a tunnel
 * ({@link SshTunnels}): no port on this computer is opened for it, so nothing else here can use the tunnel. The
 * driver gets what it expects of a {@link Socket}: blocking streams, a read timeout that ends in
 * {@link SocketTimeoutException} (MINA's pipe says "Timeout exceeded" with a plain {@code SocketException}), TLS
 * layered on top by {@code SSLSocketFactory.createSocket(socket, host, port, true)} with the database's own host
 * name, and {@code close} for cancellation.
 *
 * <p>A socket of a {@link SshTunnels.Dialer} reaches only the dialer's target, whatever address the driver passes to
 * {@link #connect}: the driver may have resolved the name on this computer first (SQL Server's driver always does), and
 * the SSH server resolves it again on its side. Every write is flushed to the channel at once: a plain socket has no
 * buffer of its own, and a driver that never calls {@code flush} would otherwise wait for an answer to bytes still
 * held here. Socket options other than the read timeout have no meaning for a channel and are kept only for reading
 * back.
 */
final class ChannelSocket extends Socket {

  private final SshTunnels.Dialer dialer;
  /** What the database's bytes pass through before the driver reads them ({@link SshTunnels.Dialer#socket}). */
  private final UnaryOperator<InputStream> watch;
  private volatile ChannelDirectTcpip channel;
  private volatile InputStream in;
  private volatile OutputStream out;
  private volatile InetSocketAddress remote;
  private volatile int soTimeout;
  private volatile boolean closed;
  private volatile boolean inputShutdown;
  private volatile boolean outputShutdown;
  private volatile boolean tcpNoDelay = true;
  private volatile boolean keepAlive;
  private volatile int linger = -1;
  private volatile int sendBuffer = 64 * 1024;
  private volatile int receiveBuffer = 64 * 1024;

  ChannelSocket(SshTunnels.Dialer dialer) {
    this(dialer, UnaryOperator.identity());
  }

  ChannelSocket(SshTunnels.Dialer dialer, UnaryOperator<InputStream> watch) {
    this.dialer = dialer;
    this.watch = watch;
  }

  @Override
  public void connect(SocketAddress endpoint) throws IOException {
    connect(endpoint, 0);
  }

  @Override
  public synchronized void connect(SocketAddress endpoint, int timeout) throws IOException {
    if (closed) {
      throw new SocketException("Socket is closed");
    }
    if (channel != null) {
      throw new SocketException("already connected");
    }
    if (!(endpoint instanceof InetSocketAddress asked)) {
      throw new IllegalArgumentException("Unsupported address type");
    }
    if (timeout < 0) {
      throw new IllegalArgumentException("connect: timeout can't be negative");
    }
    dialer.check(asked.getHostString(), asked.getPort());
    ChannelDirectTcpip opened = dialer.route().openChannel(dialer.host(), dialer.port(), timeout);
    this.remote = asked;
    this.in = watch.apply(new In((ChannelPipedInputStream) opened.getInvertedOut()));
    this.out = new Out(opened.getInvertedIn());
    this.channel = opened;
    if (closed) {
      opened.close(true);
    }
  }

  @Override
  public void bind(SocketAddress bindpoint) {
    // A channel has no local address of its own: the SSH server picks its own for the TCP connection.
  }

  @Override
  public InputStream getInputStream() throws IOException {
    InputStream s = in;
    if (closed) {
      throw new SocketException("Socket is closed");
    }
    if (s == null) {
      throw new SocketException("Socket is not connected");
    }
    if (inputShutdown) {
      throw new SocketException("Socket input is shutdown");
    }
    return s;
  }

  @Override
  public OutputStream getOutputStream() throws IOException {
    OutputStream s = out;
    if (closed) {
      throw new SocketException("Socket is closed");
    }
    if (s == null) {
      throw new SocketException("Socket is not connected");
    }
    if (outputShutdown) {
      throw new SocketException("Socket output is shutdown");
    }
    return s;
  }

  /** Ends the channel: what was written goes first, then EOF and close, without waiting here. */
  @Override
  public void close() {
    closed = true;
    ChannelDirectTcpip c = channel;
    if (c != null) {
      c.close(false);
    }
  }

  @Override
  public void shutdownInput() throws IOException {
    if (channel == null) {
      throw new SocketException("Socket is not connected");
    }
    inputShutdown = true;
  }

  /** EOF to the database, as a half-closed TCP connection: the channel's stream sends it when it closes. */
  @Override
  public void shutdownOutput() throws IOException {
    ChannelDirectTcpip c = channel;
    if (c == null) {
      throw new SocketException("Socket is not connected");
    }
    if (!outputShutdown) {
      outputShutdown = true;
      c.getInvertedIn().close();
    }
  }

  @Override
  public boolean isConnected() {
    return channel != null;
  }

  @Override
  public boolean isBound() {
    return channel != null;
  }

  @Override
  public boolean isClosed() {
    return closed;
  }

  @Override
  public boolean isInputShutdown() {
    return inputShutdown;
  }

  @Override
  public boolean isOutputShutdown() {
    return outputShutdown;
  }

  @Override
  public InetAddress getInetAddress() {
    InetSocketAddress r = remote;
    return r == null ? null : r.getAddress();
  }

  @Override
  public int getPort() {
    InetSocketAddress r = remote;
    return r == null ? 0 : r.getPort();
  }

  @Override
  public SocketAddress getRemoteSocketAddress() {
    return remote;
  }

  @Override
  public InetAddress getLocalAddress() {
    return InetAddress.getLoopbackAddress();
  }

  @Override
  public int getLocalPort() {
    return channel == null ? -1 : 0;
  }

  @Override
  public SocketAddress getLocalSocketAddress() {
    return null;
  }

  @Override
  public SocketChannel getChannel() {
    return null;
  }

  @Override
  public void setSoTimeout(int timeout) throws SocketException {
    if (timeout < 0) {
      throw new IllegalArgumentException("timeout can't be negative");
    }
    if (closed) {
      throw new SocketException("Socket is closed");
    }
    soTimeout = timeout;
  }

  @Override
  public int getSoTimeout() throws SocketException {
    if (closed) {
      throw new SocketException("Socket is closed");
    }
    return soTimeout;
  }

  @Override
  public void setTcpNoDelay(boolean on) {
    tcpNoDelay = on;
  }

  @Override
  public boolean getTcpNoDelay() {
    return tcpNoDelay;
  }

  @Override
  public void setKeepAlive(boolean on) {
    keepAlive = on;
  }

  @Override
  public boolean getKeepAlive() {
    return keepAlive;
  }

  @Override
  public void setSoLinger(boolean on, int seconds) {
    linger = on ? Math.max(0, seconds) : -1;
  }

  @Override
  public int getSoLinger() {
    return linger;
  }

  @Override
  public void setSendBufferSize(int size) {
    if (size <= 0) {
      throw new IllegalArgumentException("negative send size");
    }
    sendBuffer = size;
  }

  @Override
  public int getSendBufferSize() {
    return sendBuffer;
  }

  @Override
  public void setReceiveBufferSize(int size) {
    if (size <= 0) {
      throw new IllegalArgumentException("invalid receive size");
    }
    receiveBuffer = size;
  }

  @Override
  public int getReceiveBufferSize() {
    return receiveBuffer;
  }

  @Override
  public void setReuseAddress(boolean on) {
    // No local port.
  }

  @Override
  public boolean getReuseAddress() {
    return false;
  }

  @Override
  public void setTrafficClass(int tc) {
    // The SSH server's TCP connection carries the bytes, with its own settings.
  }

  @Override
  public int getTrafficClass() {
    return 0;
  }

  @Override
  public void setOOBInline(boolean on) {
    // A channel has no urgent data.
  }

  @Override
  public boolean getOOBInline() {
    return false;
  }

  @Override
  public void sendUrgentData(int data) throws IOException {
    throw new SocketException("Urgent data isn't supported through an SSH tunnel");
  }

  @Override
  public void setPerformancePreferences(int connectionTime, int latency, int bandwidth) {
    // Nothing to prefer: one channel of one SSH session.
  }

  /** Extended options such as {@code TCP_KEEPIDLE} (SQL Server sets them): kept, as they mean nothing here. */
  @Override
  public <T> Socket setOption(SocketOption<T> name, T value) {
    return this;
  }

  @Override
  public <T> T getOption(SocketOption<T> name) throws IOException {
    throw new UnsupportedOperationException("'" + name + "' isn't supported through an SSH tunnel");
  }

  @Override
  public Set<SocketOption<?>> supportedOptions() {
    return Set.of();
  }

  @Override
  public String toString() {
    InetSocketAddress r = remote;
    return "ChannelSocket[" + (r == null ? "unconnected" : dialer.host() + ":" + dialer.port()) + " via "
        + dialer.route().address() + "]";
  }

  /** What the database sends, with the socket's read timeout. */
  private final class In extends InputStream {
    private final ChannelPipedInputStream pipe;

    In(ChannelPipedInputStream pipe) {
      this.pipe = pipe;
    }

    @Override
    public int read() throws IOException {
      byte[] one = new byte[1];
      int n = read(one, 0, 1);
      return n < 0 ? -1 : one[0] & 0xff;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      java.util.Objects.checkFromIndexSize(off, len, b.length);
      if (inputShutdown) {
        return -1;
      }
      if (len == 0) {
        return 0;
      }
      int timeout = soTimeout;
      pipe.setTimeout(timeout);
      try {
        return pipe.read(b, off, len);
      } catch (InterruptedIOException e) {
        throw e;
      } catch (SocketException e) {
        // MINA's read timeout: "Timeout (…) exceeded after … cycles". The pipe stays usable, like a socket's.
        if (timeout > 0 && String.valueOf(e.getMessage()).startsWith("Timeout (")) {
          throw new SocketTimeoutException("Read timed out");
        }
        throw closed ? new SocketException("Socket closed") : e;
      } catch (IOException e) {
        if (closed) {
          throw new SocketException("Socket closed");
        }
        throw new SocketException("The SSH tunnel's channel closed: " + e.getMessage());
      }
    }

    @Override
    public int available() throws IOException {
      return inputShutdown ? 0 : Math.max(0, pipe.available());
    }

    @Override
    public void close() {
      ChannelSocket.this.close();
    }
  }

  /** What the driver sends: on to the channel, flushed. */
  private final class Out extends OutputStream {
    private final OutputStream channelOut;

    Out(OutputStream channelOut) {
      this.channelOut = channelOut;
    }

    @Override
    public void write(int b) throws IOException {
      write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      java.util.Objects.checkFromIndexSize(off, len, b.length);
      if (closed) {
        throw new SocketException("Socket closed");
      }
      if (outputShutdown) {
        throw new SocketException("Socket output is shutdown");
      }
      if (len == 0) {
        return;
      }
      try {
        channelOut.write(b, off, len);
        channelOut.flush();
      } catch (InterruptedIOException e) {
        throw e;
      } catch (IOException e) {
        throw new SocketException(closed ? "Socket closed" : "The SSH tunnel's channel closed: " + e.getMessage());
      }
    }

    @Override
    public void flush() throws IOException {
      if (closed || outputShutdown) {
        return;
      }
      try {
        channelOut.flush();
      } catch (InterruptedIOException e) {
        throw e;
      } catch (IOException e) {
        throw new SocketException(closed ? "Socket closed" : "The SSH tunnel's channel closed: " + e.getMessage());
      }
    }

    @Override
    public void close() {
      ChannelSocket.this.close();
    }
  }
}
