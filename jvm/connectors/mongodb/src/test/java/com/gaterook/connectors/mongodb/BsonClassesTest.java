package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import org.bson.codecs.BsonArrayCodec;
import org.bson.codecs.BsonDocumentCodec;
import org.junit.jupiter.api.Test;

/**
 * The driver's two BSON codec classes each build a codec of the other in their static initializers: two threads that
 * start with different ones can wait for each other's class for good ({@link BsonClasses}). A connection's first
 * health check and a first call with a pipeline did, and no MongoDB call of the process answered afterwards.
 */
class BsonClassesTest {

  @Test
  void theCodecClassesAreReadyOnceTheConnectorIs() throws Exception {
    // A JVM of its own: classes initialize once per process, and this one has long initialized them.
    String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
    Process child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "-cp", classpath, TwoThreads.class.getName()).redirectErrorStream(true).start();
    boolean ended = child.waitFor(60, TimeUnit.SECONDS);
    if (!ended) {
      child.destroyForcibly();
    }
    String output = new String(child.getInputStream().readAllBytes(), StandardCharsets.UTF_8);

    assertThat(ended).as("the child ended: %s", output).isTrue();
    assertThat(child.exitValue()).as("both threads got their codec: %s", output).isZero();
  }

  /**
   * The child: once the connector's class is initialized, one thread starts with the array codec and another with the
   * document codec, at the same moment. Without {@link BsonClasses} neither class is initialized by then, and the two
   * threads usually end up waiting for each other.
   */
  static final class TwoThreads {

    private TwoThreads() {}

    public static void main(String[] args) throws Exception {
      Class.forName(MongoConnector.class.getName());
      CyclicBarrier together = new CyclicBarrier(2);
      Thread array = daemon(together, BsonArrayCodec::new);
      Thread document = daemon(together, BsonDocumentCodec::new);
      array.join(20_000);
      document.join(20_000);
      boolean stuck = array.isAlive() || document.isAlive();
      if (stuck) {
        System.out.println("The codec classes wait for each other.");
      }
      // Threads that wait for a class never end: the exit ends them.
      System.exit(stuck ? 3 : 0);
    }

    private static Thread daemon(CyclicBarrier together, Runnable use) {
      Thread thread = new Thread(() -> {
        try {
          together.await();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
        use.run();
      });
      thread.setDaemon(true);
      thread.start();
      return thread;
    }
  }
}
