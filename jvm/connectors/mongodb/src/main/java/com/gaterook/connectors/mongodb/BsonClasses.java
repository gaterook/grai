package com.gaterook.connectors.mongodb;

import org.bson.codecs.BsonArrayCodec;
import org.bson.codecs.BsonDocumentCodec;

/**
 * The driver's BSON codec classes, initialized by one thread before any other uses them.
 *
 * <p>{@code BsonDocumentCodec} and {@code BsonArrayCodec} each build a codec of the other in their static
 * initializers. A thread that starts with one while another thread starts with the other leaves both waiting for the
 * other's class for good, and every later use of either class in the process waits with them. A connection's first
 * health check creates its client ({@code MongoClients.create} starts with the document codec) beside a first call
 * whose pipeline is parsed ({@link Ejson#array} starts with the array codec): the two met, the call never answered and
 * no MongoDB tool worked until the core was started again.
 *
 * <p>{@link MongoConnector} initializes this class when it is initialized itself, so the codecs are ready before a
 * call, a test or a health check can reach them.
 */
final class BsonClasses {

  static {
    // The document codec first: it initializes the array codec inside its own initializer, in this thread.
    new BsonDocumentCodec();
    new BsonArrayCodec();
  }

  private BsonClasses() {}

  /** Returns once the codec classes are initialized; the first caller initializes them. */
  static void ready() {
    // The class's own initializer did it.
  }
}
