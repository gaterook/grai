package com.gaterook.connectors.support.egress;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A server a person configured: every private range allowed, never cloud metadata, reserved addresses or the core's
 * own listener, by literal or by a name that resolves there.
 */
class ServiceAddressesTest {

  private static final int CORE_PORT = 7465;
  /** Names the core's resolver answers itself; both.internal has two addresses, any other name none. */
  private static final Map<String, String> NAMES = Map.of("db.internal", "10.1.2.3", "meta.internal",
      "169.254.169.254");

  private final EgressClients clients = new EgressClients(new EgressClients.Settings("GateRook/test",
      Set.of(CORE_PORT), host -> {
        if (host.equals("both.internal")) {
          return List.of(InetAddress.getByName("10.1.2.3"), InetAddress.getByName("169.254.169.254"));
        }
        String address = NAMES.get(host);
        if (address == null) {
          throw new UnknownHostException(host);
        }
        return List.of(InetAddress.getByName(address));
      }));
  private final ServiceAddresses addresses = ServiceAddresses.of(context(clients.egress(EgressSpec.of("c-1",
      AddressPolicy.publicOnly(Set.of(CORE_PORT))))));

  @AfterEach
  void close() {
    clients.close();
  }

  private static ExecContext context(ExecContext.Egress egress) {
    return (ExecContext) Proxy.newProxyInstance(ExecContext.class.getClassLoader(),
        new Class<?>[] {ExecContext.class}, (proxy, method, args) -> {
          if (method.getName().equals("egress")) {
            return egress;
          }
          throw new UnsupportedOperationException(method.getName());
        });
  }

  @Test
  void privateServersAreReachedByAddressAndByName() throws Exception {
    assertThat(addresses.check(URI.create("https://db.internal:8443/"))).containsExactly(
        InetAddress.getByName("10.1.2.3"));
    assertThat(addresses.check(URI.create("http://127.0.0.1:8086/"))).hasSize(1);
    assertThat(addresses.check(URI.create("https://nowhere.internal/"))).as("left to the client").isEmpty();
    assertThatThrownBy(() -> addresses.judged("nowhere.internal", 443)).isInstanceOf(UnknownHostException.class);
  }

  @Test
  void metadataReservedAddressesAndTheCoreAreNeverReached() {
    for (String url : List.of("http://169.254.169.254/", "https://meta.internal/", "https://both.internal/",
        "http://metadata.google.internal/", "http://127.0.0.1:" + CORE_PORT + "/", "http://999.1.1.1/")) {
      assertThatThrownBy(() -> addresses.check(URI.create(url))).as(url)
          .isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.kind()).isEqualTo(ConnectorException.Kind.DENIED);
            assertThat(e.getMessage()).endsWith(".");
          });
    }
    assertThatThrownBy(() -> addresses.judged("meta.internal", -1)).isInstanceOf(HostDeniedException.class)
        .hasMessageContaining("meta.internal resolves to 169.254.169.254");
    assertThatThrownBy(() -> addresses.check(URI.create("http://127.0.0.1:" + CORE_PORT + "/")))
        .hasMessageContaining("is GateRook itself");
  }
}
