package com.gaterook.connectors.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.gaterook.connectors.http.GraphqlDocument.Operation;
import com.gaterook.connectors.http.GraphqlDocument.Reason;
import com.gaterook.connectors.http.GraphqlDocument.Rejected;
import com.gaterook.connectors.http.GraphqlDocument.Type;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The GraphQL lexer and parser: the executable grammar, the operation GraphQL runs, the fields an approver is shown,
 * every refusal with its place, and the bounds a hostile document meets. Escapes are written with {@code ~} for the
 * backslash, which {@link #bs} puts back.
 */
class GraphqlDocumentTest {

  private static final long LIMIT = GraphqlDocument.MAX_BYTES;

  private static GraphqlDocument parse(String document) throws Rejected {
    return GraphqlDocument.parse(document, LIMIT);
  }

  private static Operation only(String document) throws Rejected {
    return parse(document).operation(null);
  }

  /** {@code ~} as a backslash: GraphQL escapes without escaping them in Java too. */
  private static String bs(String text) {
    return text.replace('~', '\\');
  }

  private static Rejected rejected(String document) {
    try {
      parse(document);
    } catch (Rejected e) {
      return e;
    }
    throw new AssertionError("Parsed, but should be refused: " + document);
  }

  // ── Operations ──

  @Test
  void eachOperationTypeIsWhatItsKeywordSays() throws Exception {
    assertThat(only("query Orders { orders { id } }")).satisfies(op -> {
      assertThat(op.type()).isEqualTo(Type.QUERY);
      assertThat(op.name()).isEqualTo("Orders");
      assertThat(op.label()).isEqualTo("query Orders");
    });
    assertThat(only("mutation CreateRefund { createRefund(id: 1) { id } }").type()).isEqualTo(Type.MUTATION);
    assertThat(only("subscription OnRefund { refunded { id } }").type()).isEqualTo(Type.SUBSCRIPTION);
    assertThat(only("query { a }").name()).isNull();
    // An operation may be named like a keyword.
    assertThat(only("query mutation { a }")).satisfies(op -> {
      assertThat(op.type()).isEqualTo(Type.QUERY);
      assertThat(op.name()).isEqualTo("mutation");
    });
  }

  @Test
  void theShorthandIsAnAnonymousQuery() throws Exception {
    Operation op = only("{ orders { id } }");
    assertThat(op.type()).isEqualTo(Type.QUERY);
    assertThat(op.name()).isNull();
    assertThat(op.label()).isEqualTo("query (anonymous)");
    assertThat(op.line()).isEqualTo(1);
    assertThat(op.column()).isEqualTo(1);
  }

  @Test
  void introspectionIsAQuery() throws Exception {
    GraphqlDocument doc = parse("{ __schema { queryType { name } } __type(name: \"Order\") { fields { name } } }");
    Operation op = doc.operation(null);
    assertThat(op.type()).isEqualTo(Type.QUERY);
    assertThat(doc.rootFields(op)).containsExactly("__schema", "__type");
  }

  @Test
  void severalOperationsNeedTheNameOfTheOneToRun() throws Exception {
    GraphqlDocument doc = parse("""
        query Orders { orders { id } }
        mutation CreateRefund { createRefund(order: 1) { id } }
        query Refunds { refunds { id } }""");

    assertThat(doc.operations()).extracting(Operation::label)
        .containsExactly("query Orders", "mutation CreateRefund", "query Refunds");
    assertThat(doc.operation("CreateRefund").type()).isEqualTo(Type.MUTATION);
    assertThat(doc.operation("Refunds").line()).isEqualTo(3);
    assertThatThrownBy(() -> doc.operation(null)).isInstanceOfSatisfying(Rejected.class, e -> {
      assertThat(e.reason).isEqualTo(Reason.OPERATION);
      assertThat(e.getMessage()).isEqualTo("The document has 3 operations (query Orders, mutation CreateRefund, "
          + "query Refunds): name the one to run in operationName.");
    });
    assertThatThrownBy(() -> doc.operation("Invoices")).isInstanceOf(Rejected.class)
        .hasMessage("The document has no operation named Invoices; it has query Orders, mutation CreateRefund, "
            + "query Refunds.");
    // One operation, named or not: the name given must be its own.
    assertThat(parse("query Orders { a }").operation("Orders").name()).isEqualTo("Orders");
    assertThatThrownBy(() -> parse("{ a }").operation("Orders")).isInstanceOf(Rejected.class)
        .hasMessage("The document has no operation named Orders; it has query (anonymous).");
  }

  @Test
  void anAnonymousOperationMustBeAloneAndNamesAreUnique() {
    assertThat(rejected("{ a } query Orders { b }").getMessage())
        .isEqualTo("An anonymous operation must be the only one in its document (line 1, column 1).");
    assertThat(rejected("query Orders { a } mutation { b }").reason).isEqualTo(Reason.OPERATION);
    assertThat(rejected("query Orders { a }\nquery Orders { b }").getMessage())
        .isEqualTo("Two operations are named Orders.");
    assertThat(rejected("{ ...F } fragment F on Q { a } fragment F on Q { b }").getMessage())
        .isEqualTo("Two fragments are named F.");
    assertThat(rejected("fragment F on Q { a }").getMessage())
        .isEqualTo("The document has fragments but no operation to run.");
    assertThat(rejected("  # nothing\n ,, ").getMessage()).isEqualTo("The document is empty: it needs an operation.");
  }

  // ── Selections, fragments, directives and values ──

  @Test
  void fragmentsSpreadsAndInlineFragmentsLeadToTheFieldsAnOperationRuns() throws Exception {
    GraphqlDocument doc = parse("""
        mutation Refunds($order: ID!) {
          first: createRefund(order: $order) { ...RefundFields }
          ... on Mutation @include(if: true) { notifyCustomer(order: $order) }
          ... { audit }
          ...More
          __typename
        }
        fragment RefundFields on Refund { id status amount { value currency } }
        fragment More on Mutation { second: createRefund(order: 2) { id } ...Missing }""");

    assertThat(doc.rootFields(doc.operation(null))).containsExactly("first: createRefund", "notifyCustomer",
        "audit", "second: createRefund", "...Missing (not defined)", "__typename");
  }

  @Test
  void fragmentsThatSpreadEachOtherEndTheWalk() throws Exception {
    GraphqlDocument cycle = parse("""
        query Q { ...A }
        fragment A on Query { a ...B }
        fragment B on Query { b ...A }""");
    assertThat(cycle.rootFields(cycle.operation(null))).containsExactly("a", "b");

    // Each fragment spreads the next one twice: 2^30 paths, cut by the walk's budget.
    StringBuilder doubling = new StringBuilder("query Q { ...F0 }\n");
    for (int i = 0; i < 30; i++) {
      doubling.append("fragment F").append(i).append(" on Query { ...F").append(i + 1).append(" ...F").append(i + 1)
          .append(" }\n");
    }
    doubling.append("fragment F30 on Query { leaf }\n");
    GraphqlDocument doc = parse(doubling.toString());
    long started = System.nanoTime();
    var fields = doc.rootFields(doc.operation(null));
    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
    assertThat(fields).hasSize(GraphqlDocument.MAX_ROOT_FIELDS + 1).endsWith("…");
  }

  @Test
  void manyTopFieldsAreNamedUpToTheCap() throws Exception {
    StringBuilder many = new StringBuilder("{");
    for (int i = 0; i < 150; i++) {
      many.append(" f").append(i);
    }
    GraphqlDocument doc = parse(many.append(" }").toString());
    var fields = doc.rootFields(doc.operation(null));
    assertThat(fields).hasSize(101).startsWith("f0", "f1").endsWith("f99", "…");
  }

  @Test
  void directivesArgumentsVariablesTypesAndValuesParse() throws Exception {
    Operation op = only("""
        query Search(
          $id: ID! = "in_1" @deprecated(reason: "old"),
          $matrix: [[Int!]]! = [[1, 2], [3, -0, 4e10]],
          $filter: Filter = {status: OPEN, range: {from: 1.5e-3, to: null}, tags: ["a", "b"], ok: true}
        ) @live {
          a: search(id: $id, rows: $matrix, where: {nested: [$filter, {k: $id}]}) @include(if: true) @skip(if: false) {
            ... on Invoice @defer(label: "inv") { total }
            ... @include(if: $flag) { status }
            ...Page
          }
        }
        fragment Page on Result @x(y: [1, 2.0, "z", ENUM]) { page { size } }""");
    assertThat(op.label()).isEqualTo("query Search");
  }

  @Test
  void commasAndCommentsAreIgnoredAndCommentsCounted() throws Exception {
    GraphqlDocument doc = parse("""
        # Orders of the day
        query Orders, { orders(first: 10,,, after: "x") { id, total } } # trailing
        #""");
    assertThat(doc.operation(null).name()).isEqualTo("Orders");
    assertThat(doc.comments()).isEqualTo(3);
    // A # inside a string is no comment.
    assertThat(parse("{ a(b: \"# not a comment\") }").comments()).isZero();
    assertThat(parse("{ a(b: \"\"\"# not one either\"\"\") }").comments()).isZero();
  }

  @Test
  void aByteOrderMarkIsIgnored() throws Exception {
    assertThat(only((char) 0xFEFF + "query Q { a }").name()).isEqualTo("Q");
  }

  // ── Strings ──

  @Test
  void blockStringsHoldQuotesLineBreaksAndEscapedTripleQuotes() throws Exception {
    assertThat(only(bs("""
        { a(text: \"""
            Line one "quoted"
            ~\""" still inside
          \""") b(text: \"""\""") }""")).name()).isNull();
    // Positions after a block string count its lines.
    Rejected e = rejected("{ a(t: \"\"\"one\ntwo\r\nthree\"\"\") ) }");
    assertThat(e.line).isEqualTo(3);
    assertThat(e.column).isEqualTo(11);
    assertThat(rejected("{ a(t: \"\"\"never ends) }").getMessage()).isEqualTo("Unterminated block string.");
  }

  @Test
  void stringsTakeEveryEscapeOfTheSpecification() throws Exception {
    for (String value : new String[] {"plain", "", "tab\tinside", "~\" ~~ ~/ ~b ~f ~n ~r ~t", "caf~u00e9",
        "~u{1F600} ~u{0041} ~u{000000041}", "~uD83D~uDE00", "~u00E9~u00e9", "é and 😀 as they are"}) {
      assertThat(only(bs("{ a(s: \"" + value + "\") }")).type()).as(value).isEqualTo(Type.QUERY);
    }
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "~x                 | Invalid escape sequence ~x in a string.",
      "~u12               | Invalid Unicode escape: ~u needs four hex digits.",
      "~u12G4             | Invalid Unicode escape: ~u needs four hex digits.",
      "~u{}               | Invalid Unicode escape: ~u{ needs hex digits and }.",
      "~u{12              | Invalid Unicode escape: ~u{ needs hex digits and }.",
      "~u{110000}         | Invalid Unicode escape: beyond U+10FFFF.",
      "~u{D800}           | Invalid Unicode escape: a surrogate isn't a character.",
      "~u{1G}             | Invalid Unicode escape: ~u{ needs hex digits and }.",
      "~uD800             | Invalid Unicode escape: a leading surrogate needs an escaped trailing one after it.",
      "~uD800x            | Invalid Unicode escape: a leading surrogate needs an escaped trailing one after it.",
      "~uD800~u0041       | Invalid Unicode escape: a leading surrogate needs an escaped trailing one after it.",
      "~uDC00             | Invalid Unicode escape: a trailing surrogate without a leading one."})
  void anInvalidEscapeIsRefusedWhereItStarts(String escape, String message) {
    Rejected e = rejected(bs("{ a(s: \"ok " + escape + "\") }"));
    assertThat(e.reason).isEqualTo(Reason.SYNTAX);
    assertThat(e.getMessage()).isEqualTo(bs(message));
    assertThat(e.line).isEqualTo(1);
    assertThat(e.column).isEqualTo(12);
  }

  @Test
  void aStringEndsOnItsLine() {
    Rejected e = rejected("query Q {\n  a(s: \"no end\n  ) }");
    assertThat(e.getMessage()).isEqualTo("Unterminated string.");
    assertThat(e.where()).isEqualTo("line 2, column 8");
    assertThat(rejected("{ a(s: \"ends with a backslash \\").getMessage()).isEqualTo("Unterminated string.");
  }

  @Test
  void controlCharactersAndHalfSurrogatesAreRefusedEvenInStringsAndComments() {
    assertThat(rejected("{ a(s: \"bell" + (char) 7 + "\") }").getMessage())
        .isEqualTo("Invalid character U+0007 in a string.");
    assertThat(rejected("# comment" + (char) 0 + "\n{ a }").getMessage())
        .isEqualTo("Invalid character U+0000 in a comment.");
    assertThat(rejected("{ a(s: \"\"\"" + (char) 0x1B + "[31m\"\"\") }").getMessage())
        .isEqualTo("Invalid character U+001B in a block string.");
    assertThat(rejected("{ a(s: \"half " + (char) 0xD83D + "\") }").getMessage())
        .isEqualTo("Invalid character U+D83D in a string: half a surrogate pair.");
    assertThat(rejected("{ a(s: \"half " + (char) 0xDE00 + "\") }").getMessage())
        .isEqualTo("Invalid character U+DE00 in a string: half a surrogate pair.");
    assertThat(rejected("{ a }" + (char) 0x0B).getMessage()).isEqualTo("Unexpected character U+000B.");
  }

  // ── Malformed documents ──

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
      "{                             | 1 | 2  | Expected Name, found <EOF>.",
      "{ }                           | 1 | 3  | Expected Name, found \"}\".",
      "{ a }}                        | 1 | 6  | Expected an operation (query, mutation, subscription or {) or a "
          + "fragment, found \"}\".",
      "query Q                       | 1 | 8  | Expected \"{\", found <EOF>.",
      "query Q ( ) { a }             | 1 | 11 | Expected \"$\", found \")\".",
      "query Q ($a) { a }            | 1 | 12 | Expected \":\", found \")\".",
      "query Q ($a: ) { a }          | 1 | 14 | Expected Name, found \")\".",
      "query Q ($a: [Int) { a }      | 1 | 18 | Expected \"]\", found \")\".",
      "query Q ($a: Int = $b) { a }  | 1 | 20 | Unexpected variable in a constant value: a default value or a "
          + "directive of a variable can't use one.",
      "{ a(b: ) }                    | 1 | 8  | Expected a value, found \")\".",
      "{ a() }                       | 1 | 5  | Expected Name, found \")\".",
      "{ a(: 1) }                    | 1 | 5  | Expected Name, found \":\".",
      "{ a(b: [1, 2) }               | 1 | 13 | Expected a value, found \")\".",
      "{ a(b: {c 1}) }               | 1 | 11 | Expected \":\", found Int 1.",
      "{ a @ }                       | 1 | 7  | Expected Name, found \"}\".",
      "{ ... on }                    | 1 | 10 | Expected Name, found \"}\".",
      "{ a: }                        | 1 | 6  | Expected Name, found \"}\".",
      "{ a & b }                     | 1 | 5  | Expected Name, found \"&\".",
      "fragment on on T { a }        | 1 | 10 | Expected a fragment name (it can't be \"on\"), found Name \"on\".",
      "fragment F T { a }            | 1 | 12 | Expected \"on\" and the fragment's type, found Name \"T\".",
      "fragment F($v: Int) on T { a }| 1 | 11 | Expected \"on\" and the fragment's type, found \"(\".",
      "Query { a }                   | 1 | 1  | Expected an operation (query, mutation, subscription or {) or a "
          + "fragment, found Name \"Query\".",
      "\"described\" { a }           | 1 | 13 | Expected query, mutation, subscription or fragment after a "
          + "description, found \"{\".",
      "{ a(b: 01) }                  | 1 | 9  | Invalid number: a digit after a leading 0.",
      "{ a(b: 1.) }                  | 1 | 10 | Invalid number: expected a digit, found \")\".",
      "{ a(b: 1e) }                  | 1 | 10 | Invalid number: expected a digit, found \")\".",
      "{ a(b: 0x1) }                 | 1 | 9  | Invalid number: \"x\" can't follow it.",
      "{ a(b: 1.5.3) }               | 1 | 11 | Invalid number: \".\" can't follow it.",
      "{ a(b: -) }                   | 1 | 9  | Invalid number: expected a digit, found \")\".",
      "{ a(b: 'single') }            | 1 | 8  | Unexpected single quote: GraphQL strings are in double quotes (\").",
      "{ a.b }                       | 1 | 4  | Unexpected character \".\": a fragment spread is \"...\".",
      "{ a(b: ..c) }                 | 1 | 8  | Unexpected character \".\": a fragment spread is \"...\".",
      "{ a ? }                       | 1 | 5  | Unexpected character \"?\"."})
  void aMalformedDocumentIsRefusedWithItsPlace(String document, int line, int column, String message) {
    Rejected e = rejected(document.strip());
    assertThat(e.reason).as(document).isEqualTo(Reason.SYNTAX);
    assertThat(e.getMessage()).as(document).isEqualTo(message);
    assertThat(e.line).as(document).isEqualTo(line);
    assertThat(e.column).as(document).isEqualTo(column);
  }

  @Test
  void punctuatorsOfTheTypeSystemAreNoPartOfARequest() {
    Rejected pipe = rejected("{ a | b }");
    assertThat(pipe.getMessage()).isEqualTo("Expected Name, found \"|\".");
    assertThat(pipe.where()).isEqualTo("line 1, column 5");
  }

  @Test
  void placesCountLinesOfEveryKind() {
    // LF, CRLF and CR end lines; the error is on the fourth.
    Rejected e = rejected("query Q {\n  a\r\n  b\r  c(d: ) }");
    assertThat(e.where()).isEqualTo("line 4, column 8");
    // A token in an error is quoted at most 32 characters long, without control characters.
    Rejected longName = rejected("{ a(b: 1 " + "x".repeat(40) + ") }");
    assertThat(longName.getMessage()).isEqualTo("Expected \":\", found \")\".");
    Rejected longString = rejected("query Q ($a: Int = 1) \"" + "s".repeat(40) + "\"");
    assertThat(longString.getMessage()).isEqualTo("Expected \"{\", found String \"" + "s".repeat(31) + "….");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"type Query { orders: [Order] }", "schema { query: Query }", "scalar Date",
      "extend type Query { refunds: [Refund] }", "directive @live on QUERY", "input Filter { a: Int }",
      "enum Status { OPEN }", "union Result = A | B", "interface Node { id: ID! }",
      "\"\"\"An order.\"\"\" type Order { id: ID }"})
  void typeSystemDefinitionsAreRefused(String document) {
    Rejected e = rejected(document);
    assertThat(e.getMessage()).startsWith("The document defines a schema (").endsWith("): a request holds only "
        + "operations and fragments.");
  }

  @Test
  void aDescriptionMayPrecedeAnOperationOrAFragment() throws Exception {
    GraphqlDocument doc = parse("\"Orders of the day\" query Orders { ...F } \"\"\"Fields\"\"\" fragment F on Q { a }");
    assertThat(doc.operation(null).name()).isEqualTo("Orders");
    assertThat(doc.operation(null).column()).isEqualTo(21);
  }

  // ── Bounds ──

  @Test
  void theSizeLimitIsCountedInUtf8BytesBeforeAnyToken() {
    String document = "{ a(s: \"" + "é".repeat(100) + "\") }";
    assertThat(GraphqlDocument.utf8Length(document)).isEqualTo(212);
    assertThatThrownBy(() -> GraphqlDocument.parse(document, 211)).isInstanceOfSatisfying(Rejected.class, e -> {
      assertThat(e.reason).isEqualTo(Reason.SIZE);
      assertThat(e.bytes).isEqualTo(212);
    });
    // A malformed document over the limit is refused for its size, before its syntax is looked at.
    assertThatThrownBy(() -> GraphqlDocument.parse("{ ".repeat(200), 100))
        .isInstanceOfSatisfying(Rejected.class, e -> assertThat(e.reason).isEqualTo(Reason.SIZE));
    assertThat(GraphqlDocument.utf8Length("a😀")).isEqualTo(5);
  }

  @Test
  void noDocumentIsLargerThan256KbWhateverTheCallAllows() {
    String big = "{ a(s: \"" + "x".repeat(GraphqlDocument.MAX_BYTES) + "\") }";
    assertThatThrownBy(() -> GraphqlDocument.parse(big, 10L * 1024 * 1024))
        .isInstanceOfSatisfying(Rejected.class, e -> assertThat(e.reason).isEqualTo(Reason.SIZE));
  }

  @Test
  void nestingStopsAtTheDepthLimitInSelectionsValuesAndTypes() throws Exception {
    int max = GraphqlDocument.MAX_DEPTH;
    assertThat(only("{a".repeat(max - 1) + "{b" + "}".repeat(max)).type()).isEqualTo(Type.QUERY);
    Rejected selections = rejected("{a".repeat(max) + "{b" + "}".repeat(max + 1));
    assertThat(selections.reason).isEqualTo(Reason.DEPTH);
    assertThat(selections.getMessage()).isEqualTo("The document nests deeper than 64 levels.");
    assertThat(selections.column).isEqualTo(2 * max + 1);

    assertThat(only("{ a(b: " + "[".repeat(max - 1) + "]".repeat(max - 1) + ") }").type()).isEqualTo(Type.QUERY);
    assertThat(rejected("{ a(b: " + "[".repeat(max) + "]".repeat(max) + ") }").reason).isEqualTo(Reason.DEPTH);
    assertThat(rejected("{ a(b: " + "{c: ".repeat(max) + "1" + "}".repeat(max) + ") }").reason)
        .isEqualTo(Reason.DEPTH);
    assertThat(rejected("query Q($v: " + "[".repeat(max + 1) + "Int" + "]".repeat(max + 1) + ") { a }").reason)
        .isEqualTo(Reason.DEPTH);
    // A hostile depth far beyond the limit fails as fast, without a stack overflow.
    assertThat(rejected("{a".repeat(100_000)).reason).isEqualTo(Reason.DEPTH);
    assertThat(rejected("{ a(b: " + "[".repeat(200_000) + ") }").reason).isEqualTo(Reason.DEPTH);
  }

  @Test
  void aLargeDocumentParsesInLinearTime() throws Exception {
    StringBuilder big = new StringBuilder("query Wide {");
    while (big.length() < GraphqlDocument.MAX_BYTES - 64) {
      big.append(" f(a: [1, \"x\", {b: true}]) { g h }");
    }
    String document = big.append(" }").toString();
    long started = System.nanoTime();
    assertThat(only(document).name()).isEqualTo("Wide");
    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
  }
}
