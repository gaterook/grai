package com.gaterook.connectors.http;

import com.gaterook.connector.api.Env;
import java.util.Set;

// The generic plugin host exposes GatedEgress. HTTP specifically requires
// GuardedEgress, so use the original connector's own loopback-only test fixture.
public final class Reference {
  public static void main(String[] args) throws Exception {
    var connector = new HttpConnector();
    var cfg = Fixtures.cfg("fixture", Env.DEV, args[0]);
    var call = Fixtures.call(args[1], args[2]);
    var kind = connector.classify(call, cfg, Fixtures.policy(Env.DEV, args[3])).kind();
    if (!kind.toString().equals(args[4])) throw new AssertionError(kind);
    try (var clients = Fixtures.clients(new Fixtures.Names(), Set.of())) {
      var guard = Fixtures.guard(clients, "fixture", "127.0.0.0/8");
      var ctx = args[4].equals("MUTATION")
          ? Fixtures.Context.approved(guard, connector.describeAction(call, cfg).payload())
          : Fixtures.Context.of(guard);
      System.out.print(connector.execute(call, cfg, new Fixtures.Secrets(), ctx).structuredContent());
    }
  }
}
