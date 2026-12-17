package com.gaterook.connectors.mongodb;

import static org.assertj.core.api.Assertions.assertThat;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.mongodb.MongoErrors.Change;
import com.mongodb.MongoBulkWriteException;
import com.mongodb.MongoCommandException;
import com.mongodb.MongoException;
import com.mongodb.MongoExecutionTimeoutException;
import com.mongodb.MongoInterruptedException;
import com.mongodb.MongoNotPrimaryException;
import com.mongodb.MongoOperationTimeoutException;
import com.mongodb.MongoSocketOpenException;
import com.mongodb.MongoSocketReadException;
import com.mongodb.MongoSocketReadTimeoutException;
import com.mongodb.MongoSocketWriteException;
import com.mongodb.MongoTimeoutException;
import com.mongodb.MongoWriteConcernException;
import com.mongodb.MongoWriteException;
import com.mongodb.ServerAddress;
import com.mongodb.WriteError;
import com.mongodb.bulk.BulkWriteError;
import com.mongodb.bulk.BulkWriteResult;
import com.mongodb.bulk.WriteConcernError;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.Set;
import org.bson.BsonDocument;
import org.bson.BsonInt32;
import org.bson.BsonString;
import org.junit.jupiter.api.Test;

/**
 * What a failed insert, delete, index change or drop says (report 05 §5), as for updates: once its request may have
 * reached the server, the change may have been applied, so the call is {@code OUTCOME_UNKNOWN} and says what to
 * check; a failure before the request left the client, and a refusal the server answered before changing anything,
 * stay what they were.
 */
class MongoChangeOutcomeTest {

  private static final MongoSettings SETTINGS = MongoSettings.of(Fixtures.uri(Env.DEV, "mongodb://127.0.0.1:1/orders"));
  private static final ServerAddress SERVER = new ServerAddress("127.0.0.1", 1);
  private static final List<Change> CHANGES = List.of(Change.INSERT, Change.DELETE, Change.DELETE_MANY,
      Change.CREATE_INDEX, Change.DROP_INDEX, Change.DROP_COLLECTION);

  private static ConnectorException change(MongoException e, Change kind) {
    return MongoErrors.change(e, "orders-db", SETTINGS, null, kind);
  }

  private static BsonDocument answer(int code, String message) {
    return new BsonDocument("ok", new BsonInt32(0)).append("code", new BsonInt32(code))
        .append("errmsg", new BsonString(message));
  }

  @Test
  void aChangeWhoseRequestMayHaveReachedTheServerHasAnUnknownOutcome() {
    List<MongoException> afterSending = List.of(
        new MongoSocketReadException("Prematurely reached end of stream", SERVER),
        new MongoSocketReadTimeoutException("Timeout while receiving message", SERVER, new SocketTimeoutException()),
        new MongoInterruptedException("Interrupted while receiving message", new InterruptedException()),
        new MongoWriteConcernException(new WriteConcernError(64, "WriteConcernFailed", "waiting for replication timed "
            + "out", new BsonDocument()), SERVER),
        new MongoNotPrimaryException(answer(10107, "not primary"), SERVER),
        new MongoCommandException(answer(50, "operation exceeded time limit"), SERVER),
        new MongoExecutionTimeoutException(50, "operation exceeded time limit"));
    for (Change kind : CHANGES) {
      for (MongoException e : afterSending) {
        ConnectorException out = change(e, kind);
        assertThat(out.kind()).as(kind + " " + e.getClass().getSimpleName())
            .isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
        assertThat(out.getMessage()).as(kind + " " + e.getClass().getSimpleName()).startsWith("Outcome unknown: ")
            .contains("orders-db").endsWith(kind.effect);
        assertThat(out.countsForCircuitBreaker()).isFalse();
      }
    }
    assertThat(change(new MongoSocketReadException("closed", SERVER), Change.DROP_COLLECTION).getMessage())
        .isEqualTo("Outcome unknown: the connection to orders-db was lost after the drop was sent, before MongoDB "
            + "answered. It may have dropped the collection; list the collections with describe_connection before "
            + "retrying.");
    assertThat(change(new MongoCommandException(answer(50, "operation exceeded time limit"), SERVER),
        Change.CREATE_INDEX).getMessage()).startsWith("Outcome unknown: MongoDB stopped the index build on orders-db "
        + "while it ran (operation exceeded time limit).");
  }

  @Test
  void anInsertTheServerAppliedButCouldNotConfirmHasAnUnknownOutcome() {
    BulkWriteResult two = BulkWriteResult.acknowledged(2, 0, 0, 0, List.of(), List.of());
    MongoBulkWriteException unconfirmed = new MongoBulkWriteException(two, List.of(), new WriteConcernError(64,
        "WriteConcernFailed", "waiting for replication timed out", new BsonDocument()), SERVER, Set.of());
    MongoBulkWriteException both = new MongoBulkWriteException(two, List.of(new BulkWriteError(11000,
        "E11000 duplicate key error", new BsonDocument(), 2)), new WriteConcernError(64, "WriteConcernFailed",
        "no quorum", new BsonDocument()), SERVER, Set.of());

    for (MongoBulkWriteException e : List.of(unconfirmed, both)) {
      ConnectorException out = change(e, Change.INSERT);
      assertThat(out.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
      assertThat(out.getMessage()).startsWith("Outcome unknown: MongoDB applied the insert on orders-db but couldn't "
          + "confirm it with its replicas").endsWith("It may have inserted documents; read them before retrying.");
    }
  }

  @Test
  void aDeleteManyThatStoppedAtAnErrorMayHaveDeletedTheDocumentsBefore() {
    MongoWriteException partway = new MongoWriteException(new WriteError(20, "cannot remove from a capped "
        + "collection", new BsonDocument()), SERVER);

    ConnectorException many = change(partway, Change.DELETE_MANY);
    ConnectorException one = change(partway, Change.DELETE);

    assertThat(many.kind()).isEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
    assertThat(many.getMessage()).contains("MongoDB stopped deleting on orders-db at an error: cannot remove from a "
        + "capped collection (code 20). Documents it deleted before the error stay deleted.");
    assertThat(one.kind()).as("one document is deleted or not").isEqualTo(ConnectorException.Kind.RESOURCE_ERROR);
  }

  @Test
  void aFailureBeforeTheRequestLeftTheClientOrARefusalStaysWhatItWas() {
    List<MongoException> neverApplied = List.of(
        new MongoSocketOpenException("Exception opening socket", SERVER, new ConnectException("Connection refused")),
        new MongoSocketWriteException("Exception sending message", SERVER, new IOException("Broken pipe")),
        new MongoTimeoutException("Timed out while waiting for a server that matches WritableServerSelector"),
        new MongoCommandException(answer(13, "not authorized on orders to execute command"), SERVER),
        new MongoCommandException(answer(27, "index not found with name [status_1]"), SERVER),
        new MongoCommandException(answer(85, "An existing index has the same name as the requested index"), SERVER));
    for (Change kind : CHANGES) {
      for (MongoException e : neverApplied) {
        ConnectorException out = change(e, kind);
        assertThat(out.kind()).as(kind + " " + e.getMessage()).isNotEqualTo(ConnectorException.Kind.OUTCOME_UNKNOWN);
        assertThat(out.getMessage()).isEqualTo(MongoErrors.call(e, "orders-db", SETTINGS, null).getMessage());
      }
    }
  }

  @Test
  void theCallsOwnDeadlineIsATimeoutThatSaysWhatToCheck() {
    for (Change kind : CHANGES) {
      ConnectorException out = change(new MongoOperationTimeoutException("Timeout while receiving message"), kind);
      assertThat(out.kind()).isEqualTo(ConnectorException.Kind.TIMEOUT);
      assertThat(out.getMessage()).isEqualTo("The operation exceeded its time limit on orders-db. " + kind.timeout);
    }
    // The updates' words are the ones they always had.
    assertThat(MongoErrors.update(new MongoOperationTimeoutException("Timeout"), "orders-db", SETTINGS, null, false)
        .getMessage()).isEqualTo("The operation exceeded its time limit on orders-db. An update may have applied "
        + "changes before the timeout; check the documents before retrying.");
  }

  @Test
  void anIndexBuildSaysWhetherItBuiltAnything() {
    assertThat(MongoChanges.created(BsonDocument.parse("{numIndexesBefore: 1, numIndexesAfter: 2, ok: 1}"))).isTrue();
    assertThat(MongoChanges.created(BsonDocument.parse("{numIndexesBefore: 2, numIndexesAfter: 2, "
        + "note: 'all indexes already exist', ok: 1}"))).isFalse();
    assertThat(MongoChanges.created(BsonDocument.parse("{raw: {'s0/h:1': {numIndexesBefore: 2, numIndexesAfter: 2},"
        + " 's1/h:2': {numIndexesBefore: 1, numIndexesAfter: 2}}, ok: 1}"))).isTrue();
    assertThat(MongoChanges.created(BsonDocument.parse("{raw: {'s0/h:1': {numIndexesBefore: 2, numIndexesAfter: 2,"
        + " note: 'all indexes already exist'}}, ok: 1}"))).isFalse();
  }
}
