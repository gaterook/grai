package com.gaterook.connectors.cloudflare;

import com.gaterook.connectors.support.OutputSanitizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * D1's SQL, read without I/O by its tokens in SQLite's dialect. D1's HTTP API runs whatever the token may run, so the
 * connector decides itself, before anything is sent, what a call may run: {@link #read} a single statement that reads,
 * {@link #changes} the statements a person approves.
 *
 * <p>The tokens are SQLite's: {@code '…'} strings with {@code ''} doubled; names in {@code "…"} or {@code `…`} with
 * the quote doubled, or in {@code […]}; {@code --} comments to the end of the line and block comments; blob literals
 * {@code X'…'}; numbers; the parameters {@code ?} and {@code ?NNN}. A keyword is a word outside all of these, in any
 * case. What can't be read with certainty is refused and never runs: an open string, name or comment, a comment inside
 * a comment, control or invisible characters anywhere, a character outside ASCII outside quotes and comments, a named
 * parameter ({@code :name}, {@code @name}, {@code $name}, {@code #name}), a {@code $} inside a name, a blob literal
 * that isn't pairs of hexadecimal digits.
 *
 * <p>A statement ends at a semicolon outside all of these, except inside the {@code BEGIN … END} of a
 * {@code CREATE TRIGGER}: its body ends at the {@code END} that follows a semicolon, as SQLite's grammar has it.
 */
final class D1Sql {

  /** D1's longest statement. */
  static final int MAX_LENGTH = 100_000;
  /** Statements one call of {@code cloudflare_d1_execute} runs at most. */
  static final int MAX_STATEMENTS = 20;
  /** D1 binds at most 100 parameters per statement. */
  static final int MAX_PARAMS = 100;
  /** The longest text one parameter may hold. */
  static final int MAX_PARAM_CHARS = 100_000;
  /** The pragmas that read a table or an index, written {@code PRAGMA name(argument)}. */
  static final Set<String> PRAGMAS = Set.of("table_info", "table_xinfo", "table_list", "index_list", "index_info",
      "index_xinfo", "foreign_key_list");
  /** Functions never called: they reach files, load code or hand out a tokenizer's pointer. */
  static final Set<String> FUNCTIONS = Set.of("load_extension", "writefile", "readfile", "edit", "fts3_tokenizer");

  static final String UNREADABLE = "d1_unreadable";
  static final String NOT_A_READ = "d1_not_a_read";
  static final String NOT_A_CHANGE = "d1_not_a_change";
  static final String REFUSED = "d1_refused";
  static final String STATEMENTS = "d1_statements";

  /** Words that never stand in a read: a change (also after a WITH), another database, transaction control. */
  private static final Set<String> NEVER_IN_A_READ = Set.of("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE",
      "DROP", "ALTER", "ATTACH", "DETACH", "VACUUM", "REINDEX", "ANALYZE", "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT",
      "RELEASE", "PRAGMA");
  private static final Set<String> CHANGES = Set.of("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER",
      "DROP");
  /** Words refused anywhere in a change: they reach other database files, rewrite the file or set the connection. */
  private static final Set<String> NEVER_IN_A_CHANGE = Set.of("ATTACH", "DETACH", "VACUUM", "PRAGMA");
  private static final Set<String> TRANSACTION = Set.of("BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT",
      "RELEASE");
  private static final Set<String> OBJECTS = Set.of("TABLE", "INDEX", "VIEW", "TRIGGER");
  private static final String CHANGE_HINT = "Changes go through cloudflare_d1_execute, which a person approves.";

  private D1Sql() {}

  /** One token: a word, a quoted name (its content), a string, a blob, a number, a parameter or a character. */
  record Token(Type type, String text, int start, int end) {

    enum Type { WORD, QUOTED, STRING, BLOB, NUMBER, PARAM, PUNCT, SEMI }

    boolean is(String word) {
      return type == Type.WORD && text.equalsIgnoreCase(word);
    }

    boolean punct(char c) {
      return type == Type.PUNCT && text.charAt(0) == c;
    }

    /** A word or a quoted name: what may name a table or call a function. */
    boolean name() {
      return type == Type.WORD || type == Type.QUOTED;
    }

    String upper() {
      return text.toUpperCase(Locale.ROOT);
    }
  }

  private static final Token NONE = new Token(Token.Type.PUNCT, " ", -1, -1);

  /** One statement: its tokens without comments (a trigger's body keeps its semicolons), and its place in the text. */
  record Statement(List<Token> tokens, int start, int end) {

    String text(String sql) {
      return sql.substring(start, end);
    }
  }

  /** A read: its first keyword ({@code SELECT}, {@code WITH}, {@code VALUES}, {@code EXPLAIN}, {@code PRAGMA}). */
  record Read(String kind, int parameters) {}

  /**
   * One statement of a change, as the approval describes it.
   *
   * @param kind     {@code INSERT}, {@code UPDATE}, {@code CREATE TABLE}, {@code DROP INDEX} and so on
   * @param name     the object it names, its parts unquoted ({@code ["main", "users"]}); empty when not found
   * @param everyRow an {@code UPDATE} or {@code DELETE} without {@code WHERE}
   * @param dropped  what a {@code DROP} or an {@code ALTER TABLE … DROP} removes, or {@code null}
   */
  record Write(String kind, List<String> name, boolean everyRow, String dropped, int start, int end) {

    String text(String sql) {
      return sql.substring(start, end);
    }

    /** {@code users}, {@code main.users}, or {@code ?} when the name wasn't found. */
    String object() {
      return name.isEmpty() ? "?" : String.join(".", name);
    }

    /** {@code DELETE FROM users}, {@code CREATE INDEX users_by_email}. */
    String title() {
      return switch (kind) {
        case "INSERT", "REPLACE" -> kind + " INTO " + object();
        case "DELETE" -> "DELETE FROM " + object();
        default -> kind + " " + object();
      };
    }
  }

  /** The statements of a change and the parameters of its only statement (none with several). */
  record Script(List<Write> statements, int parameters) {}

  // ── Reads ────────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * One statement that reads, or a refusal: {@code SELECT}, {@code WITH … SELECT}, {@code VALUES},
   * {@code EXPLAIN [QUERY PLAN]} of those, or {@code PRAGMA name(argument)} of a pragma that reads ({@link #PRAGMAS}).
   * None of {@link #NEVER_IN_A_READ} may stand anywhere as a keyword ({@code replace(…)} is the function), and none of
   * {@link #FUNCTIONS} may be called.
   */
  static Read read(String sql) throws Refusal {
    List<Statement> statements = statements(sql);
    if (statements.size() > 1) {
      throw new Refusal("d1_one_statement", "cloudflare_d1 runs one statement per call: this text has "
          + statements.size() + ".", "Send them one by one.");
    }
    List<Token> t = statements.getFirst().tokens();
    if (t.getFirst().type() != Token.Type.WORD) {
      throw unreadable("The statement doesn't start with a keyword.");
    }
    String kind = t.getFirst().upper();
    switch (kind) {
      case "PRAGMA" -> {
        pragma(t);
        return new Read(kind, 0);
      }
      case "EXPLAIN" -> {
        int k = at(t, 1).is("QUERY") && at(t, 2).is("PLAN") ? 3 : 1;
        Token explained = at(t, k);
        if (!explained.is("SELECT") && !explained.is("WITH") && !explained.is("VALUES")) {
          throw new Refusal(NOT_A_READ, "cloudflare_d1 explains reads only: EXPLAIN or EXPLAIN QUERY PLAN of SELECT, "
              + "WITH … SELECT or VALUES.", null);
        }
      }
      case "SELECT", "WITH", "VALUES" -> {
        // Read on.
      }
      default -> throw notARead(kind);
    }
    for (int k = 0; k < t.size(); k++) {
      Token x = t.get(k);
      function(t, k);
      if (x.type() != Token.Type.WORD) {
        continue;
      }
      String w = x.upper();
      if (w.equals("REPLACE") && at(t, k + 1).punct('(')) {
        continue; // replace(text, from, to), the function
      }
      if (NEVER_IN_A_READ.contains(w)) {
        throw new Refusal(CHANGES.contains(w) ? NOT_A_READ : REFUSED, w + " has no place in a read: cloudflare_d1 "
            + "runs only statements that read. A name spelled like this keyword is quoted: \"" + x.text() + "\".",
            CHANGES.contains(w) ? CHANGE_HINT : null);
      }
    }
    return new Read(kind, parameters(t));
  }

  private static Refusal notARead(String kind) {
    if (CHANGES.contains(kind)) {
      return new Refusal(NOT_A_READ, kind + " changes data or schema, and cloudflare_d1 only reads.", CHANGE_HINT);
    }
    if (TRANSACTION.contains(kind) || NEVER_IN_A_CHANGE.contains(kind) || kind.equals("REINDEX")
        || kind.equals("ANALYZE")) {
      return new Refusal(REFUSED, kind + " isn't a statement GateRook runs on D1.", null);
    }
    return new Refusal(NOT_A_READ, kind + " isn't a read GateRook runs on D1: it runs SELECT, WITH … SELECT, VALUES, "
        + "EXPLAIN [QUERY PLAN] of those, and PRAGMA table_info(name) and the other pragmas that read a table or an "
        + "index.", null);
  }

  /** {@code PRAGMA name(argument)} of a pragma that reads, and nothing else. */
  private static void pragma(List<Token> t) throws Refusal {
    Token name = at(t, 1);
    Token argument = at(t, 3);
    boolean reads = t.size() == 5 && name.type() == Token.Type.WORD
        && PRAGMAS.contains(name.text().toLowerCase(Locale.ROOT)) && at(t, 2).punct('(') && at(t, 4).punct(')')
        && (argument.name() || argument.type() == Token.Type.STRING);
    if (!reads) {
      throw new Refusal(REFUSED, "GateRook runs a PRAGMA only when it reads a table or an index: PRAGMA "
          + "table_info(name), and table_xinfo, table_list, index_list, index_info, index_xinfo or foreign_key_list "
          + "the same way.", "The tables view lists every table, view, index and trigger.");
    }
  }

  // ── Changes ──────────────────────────────────────────────────────────────────────────────────────────────────

  /**
   * The statements of a change, or a refusal: up to {@link #MAX_STATEMENTS} of {@code INSERT}, {@code REPLACE},
   * {@code UPDATE}, {@code DELETE}, and {@code CREATE}, {@code ALTER} and {@code DROP} of tables, indexes, views and
   * triggers (an FTS5 virtual table too). Never {@code ATTACH}, {@code DETACH}, {@code VACUUM} or a {@code PRAGMA},
   * anywhere, no transaction control, no call of {@link #FUNCTIONS}; parameters only with one statement.
   */
  static Script changes(String sql) throws Refusal {
    List<Statement> statements = statements(sql);
    if (statements.size() > MAX_STATEMENTS) {
      throw new Refusal(STATEMENTS, "cloudflare_d1_execute runs at most " + MAX_STATEMENTS + " statements per call: "
          + "this text has " + statements.size() + ".", "Split them into several calls.");
    }
    List<Write> out = new ArrayList<>();
    int parameters = 0;
    for (Statement s : statements) {
      out.add(write(s));
      parameters = Math.max(parameters, parameters(s.tokens()));
    }
    if (statements.size() > 1 && parameters > 0) {
      throw new Refusal(STATEMENTS, "Parameters (?) go with one statement per call, and this text has "
          + statements.size() + ".", "Send the statement that takes params on its own.");
    }
    return new Script(List.copyOf(out), parameters);
  }

  private static Write write(Statement s) throws Refusal {
    List<Token> t = s.tokens();
    if (t.getFirst().type() != Token.Type.WORD) {
      throw unreadable("A statement doesn't start with a keyword.");
    }
    for (int k = 0; k < t.size(); k++) {
      function(t, k);
      if (NEVER_IN_A_CHANGE.contains(t.get(k).type() == Token.Type.WORD ? t.get(k).upper() : "")) {
        throw new Refusal(REFUSED, t.get(k).upper() + " isn't run on D1 by GateRook: it reaches other database "
            + "files, rewrites the file or changes how the database runs. A name spelled like this keyword is "
            + "quoted: \"" + t.get(k).text() + "\".", null);
      }
    }
    String w = t.getFirst().upper();
    return switch (w) {
      case "INSERT", "REPLACE" -> {
        int k = 1;
        if (w.equals("INSERT") && at(t, k).is("OR")) {
          k += 2;
        }
        if (at(t, k).is("INTO")) {
          k++;
        }
        yield new Write(w, name(t, k), false, null, s.start(), s.end());
      }
      case "UPDATE" -> new Write(w, name(t, at(t, 1).is("OR") ? 3 : 1), !topLevel(t, "WHERE"), null, s.start(),
          s.end());
      case "DELETE" -> new Write(w, name(t, at(t, 1).is("FROM") ? 2 : 1), !topLevel(t, "WHERE"), null, s.start(),
          s.end());
      case "CREATE" -> create(s);
      case "ALTER" -> alter(s);
      case "DROP" -> {
        String object = at(t, 1).upper();
        if (!OBJECTS.contains(object) || at(t, 1).type() != Token.Type.WORD) {
          throw new Refusal(REFUSED, "DROP " + at(t, 1).text() + " isn't run: cloudflare_d1_execute drops tables, "
              + "indexes, views and triggers.", null);
        }
        List<String> name = name(t, at(t, 2).is("IF") && at(t, 3).is("EXISTS") ? 4 : 2);
        yield new Write("DROP " + object, name, false, object.toLowerCase(Locale.ROOT) + " "
            + (name.isEmpty() ? "?" : String.join(".", name)), s.start(), s.end());
      }
      case "SELECT", "VALUES", "EXPLAIN" -> throw new Refusal(NOT_A_CHANGE, w + " reads: run it with cloudflare_d1 "
          + "view query.", null);
      case "WITH" -> throw new Refusal(NOT_A_CHANGE, t.stream().anyMatch(x -> x.is("INSERT") || x.is("UPDATE")
          || x.is("DELETE") || x.is("REPLACE")) ? "A WITH before a change isn't taken: write the change with a "
          + "subquery instead." : "WITH … SELECT reads: run it with cloudflare_d1 view query.", null);
      default -> throw new Refusal(REFUSED, TRANSACTION.contains(w) ? "Transaction control isn't run: the "
          + "statements of one call run as one D1 batch." : w + " isn't a statement cloudflare_d1_execute runs: it "
          + "runs INSERT, REPLACE, UPDATE, DELETE, and CREATE, ALTER and DROP of tables, indexes, views and "
          + "triggers.", null);
    };
  }

  private static Write create(Statement s) throws Refusal {
    List<Token> t = s.tokens();
    int k = 1;
    if (at(t, k).is("TEMP") || at(t, k).is("TEMPORARY")) {
      k++;
    }
    boolean virtual = false;
    if (at(t, k).is("UNIQUE") && at(t, k + 1).is("INDEX")) {
      k++;
    } else if (at(t, k).is("VIRTUAL") && at(t, k + 1).is("TABLE")) {
      virtual = true;
      k++;
    }
    String object = at(t, k).upper();
    if (at(t, k).type() != Token.Type.WORD || !OBJECTS.contains(object)) {
      throw new Refusal(REFUSED, "CREATE " + at(t, k).text() + " isn't run: cloudflare_d1_execute creates tables, "
          + "indexes, views and triggers.", null);
    }
    k++;
    if (at(t, k).is("IF") && at(t, k + 1).is("NOT") && at(t, k + 2).is("EXISTS")) {
      k += 3;
    }
    List<String> name = name(t, k);
    if (virtual) {
      int using = -1;
      for (int j = k; j < t.size(); j++) {
        if (t.get(j).is("USING")) {
          using = j;
          break;
        }
      }
      if (using < 0 || !at(t, using + 1).name() || !at(t, using + 1).text().equalsIgnoreCase("fts5")) {
        throw new Refusal(REFUSED, "cloudflare_d1_execute creates FTS5 virtual tables only (USING fts5), the module "
            + "D1 documents.", null);
      }
    }
    return new Write("CREATE " + (virtual ? "VIRTUAL TABLE" : object), name, false, null, s.start(), s.end());
  }

  private static Write alter(Statement s) throws Refusal {
    List<Token> t = s.tokens();
    if (!at(t, 1).is("TABLE")) {
      throw new Refusal(REFUSED, "ALTER " + at(t, 1).text() + " isn't run: SQLite alters tables only.", null);
    }
    List<String> name = name(t, 2);
    String dropped = null;
    for (int k = 2; k < t.size(); k++) {
      if (t.get(k).is("DROP")) {
        Token column = at(t, k + 1).is("COLUMN") ? at(t, k + 2) : at(t, k + 1);
        dropped = "column " + column.text() + " of " + (name.isEmpty() ? "?" : String.join(".", name));
        break;
      }
    }
    return new Write("ALTER TABLE", name, false, dropped, s.start(), s.end());
  }

  /** {@code [schema.]name} at {@code k}, its parts unquoted; empty when the tokens there aren't one. */
  private static List<String> name(List<Token> t, int k) {
    Token first = at(t, k);
    if (!first.name() && first.type() != Token.Type.STRING) {
      return List.of();
    }
    Token second = at(t, k + 2);
    if (at(t, k + 1).punct('.') && (second.name() || second.type() == Token.Type.STRING)) {
      return List.of(first.text(), second.text());
    }
    return List.of(first.text());
  }

  /** Whether {@code word} stands outside every parenthesis of the statement: its own WHERE, not a subquery's. */
  private static boolean topLevel(List<Token> t, String word) {
    int depth = 0;
    for (Token x : t) {
      if (x.punct('(')) {
        depth++;
      } else if (x.punct(')')) {
        depth--;
      } else if (depth == 0 && x.is(word)) {
        return true;
      }
    }
    return false;
  }

  // ── Both ─────────────────────────────────────────────────────────────────────────────────────────────────────

  /** Refuses a call of one of {@link #FUNCTIONS} at {@code k}: its name, bare or quoted, before a parenthesis. */
  private static void function(List<Token> t, int k) throws Refusal {
    Token x = t.get(k);
    if (x.name() && FUNCTIONS.contains(x.text().toLowerCase(Locale.ROOT)) && at(t, k + 1).punct('(')) {
      throw new Refusal(REFUSED, x.text() + "() isn't called on D1 by GateRook: it reaches files, loads code or "
          + "exposes the database's internals.", null);
    }
  }

  /**
   * How many parameters a statement takes, by SQLite's rule: {@code ?} takes the number after the largest so far,
   * {@code ?NNN} its own.
   */
  static int parameters(List<Token> t) throws Refusal {
    int max = 0;
    for (Token x : t) {
      if (x.type() != Token.Type.PARAM) {
        continue;
      }
      int index = max + 1;
      if (x.text().length() > 1) {
        index = x.text().length() > 4 ? Integer.MAX_VALUE : Integer.parseInt(x.text().substring(1));
      }
      if (index < 1 || index > MAX_PARAMS) {
        throw Refusal.badInput("The statement takes more than " + MAX_PARAMS + " parameters, or names ?0: D1 binds ?1 "
            + "to ?" + MAX_PARAMS + ".", null);
      }
      max = Math.max(max, index);
    }
    return max;
  }

  /** The call's {@code sql}, or {@code null} when it has none; {@link #lex} checks the text itself. */
  static String sql(ObjectNode args) throws Refusal {
    JsonNode n = args.get("sql");
    if (n == null || n.isNull()) {
      return null;
    }
    if (!n.isString()) {
      throw Refusal.badInput("sql must be text.", null);
    }
    return n.asString();
  }

  /**
   * The {@code params} of a call: one text, number, boolean or {@code null} per parameter of the statement, sent as
   * D1's {@code params} and never written into the statement. {@code null} when the call has none and needs none.
   */
  static ArrayNode params(ObjectNode args, int expected) throws Refusal {
    JsonNode n = args.get("params");
    if (n == null || n.isNull()) {
      if (expected > 0) {
        throw Refusal.badInput("The statement takes " + expected + (expected == 1 ? " parameter" : " parameters")
            + " (?), and the call passes no params.", "Pass params: one value per parameter, in order.");
      }
      return null;
    }
    if (!(n instanceof ArrayNode list)) {
      throw Refusal.badInput("params must be a list of values.", null);
    }
    if (list.size() != expected) {
      throw Refusal.badInput("The statement takes " + expected + (expected == 1 ? " parameter" : " parameters")
          + " (?), and params holds " + list.size() + ".", null);
    }
    for (JsonNode v : list) {
      if (!(v.isString() || v.isNumber() || v.isBoolean() || v.isNull())) {
        throw Refusal.badInput("Each of params is text, a number, true, false or null.", null);
      }
      if (v.isString() && v.asString().length() > MAX_PARAM_CHARS) {
        throw Refusal.badInput("A parameter is longer than " + MAX_PARAM_CHARS + " characters.", null);
      }
    }
    return list.deepCopy();
  }

  /** The text split into statements, or why it can't be read with certainty. */
  static List<Statement> statements(String sql) throws Refusal {
    List<Token> tokens = lex(sql);
    List<Statement> out = new ArrayList<>();
    List<Token> current = new ArrayList<>();
    boolean trigger = false;
    boolean body = false;
    for (Token x : tokens) {
      if (x.type() == Token.Type.SEMI && !body) {
        if (!current.isEmpty()) {
          out.add(statement(current));
        }
        current = new ArrayList<>();
        trigger = false;
        continue;
      }
      Token previous = current.isEmpty() ? null : current.getLast();
      current.add(x);
      if (!trigger && x.is("TRIGGER") && current.getFirst().is("CREATE") && (current.size() == 2
          || current.size() == 3 && (current.get(1).is("TEMP") || current.get(1).is("TEMPORARY")))) {
        trigger = true;
      } else if (trigger && !body && x.is("BEGIN")) {
        body = true;
      } else if (body && x.is("END") && previous != null && previous.type() == Token.Type.SEMI) {
        body = false;
      }
    }
    if (body) {
      throw unreadable("The BEGIN … END of a CREATE TRIGGER isn't closed.");
    }
    if (!current.isEmpty()) {
      out.add(statement(current));
    }
    if (out.isEmpty()) {
      throw unreadable("The text holds no statement.");
    }
    for (Statement s : out) {
      List<Token> t = s.tokens();
      boolean isTrigger = t.getFirst().is("CREATE") && (at(t, 1).is("TRIGGER") || at(t, 2).is("TRIGGER")
          && (at(t, 1).is("TEMP") || at(t, 1).is("TEMPORARY")));
      if (isTrigger && t.stream().filter(x -> x.is("BEGIN")).count() != 1) {
        throw unreadable("A CREATE TRIGGER is read with exactly one BEGIN, its body's: quote a name spelled BEGIN.");
      }
    }
    return List.copyOf(out);
  }

  private static Statement statement(List<Token> tokens) {
    return new Statement(List.copyOf(tokens), tokens.getFirst().start(), tokens.getLast().end());
  }

  /** The tokens of the text, comments dropped, or a refusal of what can't be read with certainty. */
  static List<Token> lex(String sql) throws Refusal {
    if (sql == null || sql.isBlank()) {
      throw unreadable("The statement is empty.");
    }
    if (sql.length() > MAX_LENGTH) {
      throw unreadable("The text is longer than " + MAX_LENGTH + " characters, D1's limit for a statement.");
    }
    if (!OutputSanitizer.isClean(sql)) {
      throw new Refusal(UNREADABLE, "The text holds control or invisible characters, which an approver can't see "
          + "and GateRook doesn't read.", "Pass text that holds them in params.");
    }
    List<Token> out = new ArrayList<>();
    int n = sql.length();
    int i = 0;
    while (i < n) {
      char c = sql.charAt(i);
      if (c == ' ' || c == '\t' || c == '\n') {
        i++;
        continue;
      }
      char next = i + 1 < n ? sql.charAt(i + 1) : 0;
      if (c == '-' && next == '-') {
        // SQLite ends a line comment at a line feed only.
        int end = sql.indexOf('\n', i);
        i = end < 0 ? n : end + 1;
        continue;
      }
      if (c == '/' && next == '*') {
        int close = sql.indexOf("*/", i + 2);
        if (close < 0) {
          // SQLite would read the rest of the text as a comment; GateRook doesn't guess.
          throw unreadable("A comment isn't closed.");
        }
        int inner = sql.indexOf("/*", i + 2);
        if (inner >= 0 && inner < close) {
          throw unreadable("A comment inside a comment isn't read.");
        }
        i = close + 2;
        continue;
      }
      if (c > 0x7E) {
        throw unreadable("Characters outside ASCII are read only inside quotes, strings and comments: write \"name\" "
            + "or '…'.");
      }
      if (c == '\'' || c == '"' || c == '`') {
        int j = i + 1;
        StringBuilder value = new StringBuilder();
        boolean closed = false;
        while (j < n) {
          char d = sql.charAt(j);
          if (d == c) {
            if (j + 1 < n && sql.charAt(j + 1) == c) {
              value.append(c);
              j += 2;
              continue;
            }
            closed = true;
            j++;
            break;
          }
          value.append(d);
          j++;
        }
        if (!closed) {
          throw unreadable(c == '\'' ? "A string isn't closed." : "A quoted name isn't closed.");
        }
        out.add(new Token(c == '\'' ? Token.Type.STRING : Token.Type.QUOTED, value.toString(), i, j));
        i = j;
        continue;
      }
      if (c == '[') {
        int close = sql.indexOf(']', i + 1);
        if (close < 0) {
          throw unreadable("A name in [ ] isn't closed.");
        }
        out.add(new Token(Token.Type.QUOTED, sql.substring(i + 1, close), i, close + 1));
        i = close + 1;
        continue;
      }
      if ((c == 'x' || c == 'X') && next == '\'') {
        int close = sql.indexOf('\'', i + 2);
        String hex = close < 0 ? "?" : sql.substring(i + 2, close);
        if (close < 0 || hex.length() % 2 != 0 || !hex.chars().allMatch(D1Sql::hexDigit)) {
          throw unreadable("A blob literal X'…' holds pairs of hexadecimal digits, and nothing else.");
        }
        out.add(new Token(Token.Type.BLOB, hex, i, close + 1));
        i = close + 1;
        continue;
      }
      if (letter(c) || c == '_') {
        int j = i + 1;
        while (j < n && (letter(sql.charAt(j)) || digit(sql.charAt(j)) || sql.charAt(j) == '_')) {
          j++;
        }
        if (j < n && sql.charAt(j) == '$') {
          throw unreadable("A $ inside a name isn't read: quote the name.");
        }
        out.add(new Token(Token.Type.WORD, sql.substring(i, j), i, j));
        i = j;
        continue;
      }
      if (digit(c) || (c == '.' && digit(next))) {
        int j = number(sql, i);
        out.add(new Token(Token.Type.NUMBER, sql.substring(i, j), i, j));
        i = j;
        continue;
      }
      if (c == '?') {
        int j = i + 1;
        while (j < n && digit(sql.charAt(j))) {
          j++;
        }
        out.add(new Token(Token.Type.PARAM, sql.substring(i, j), i, j));
        i = j;
        continue;
      }
      if (c == ':' || c == '@' || c == '$' || c == '#') {
        throw unreadable("Named parameters (:name, @name, $name) aren't read: write ? and pass params.");
      }
      out.add(new Token(c == ';' ? Token.Type.SEMI : Token.Type.PUNCT, String.valueOf(c), i, i + 1));
      i++;
    }
    return out;
  }

  /**
   * The end of a number at {@code i}: digits with a point and an exponent, or {@code 0x} and hexadecimal digits.
   * Letters right after it form a word of their own, so that a keyword can't hide behind digits.
   */
  private static int number(String sql, int i) {
    int n = sql.length();
    int j = i;
    if (sql.charAt(j) == '0' && j + 2 < n && (sql.charAt(j + 1) == 'x' || sql.charAt(j + 1) == 'X')
        && hexDigit(sql.charAt(j + 2))) {
      j += 2;
      while (j < n && hexDigit(sql.charAt(j))) {
        j++;
      }
      return j;
    }
    while (j < n && digit(sql.charAt(j))) {
      j++;
    }
    if (j < n && sql.charAt(j) == '.') {
      j++;
      while (j < n && digit(sql.charAt(j))) {
        j++;
      }
    }
    if (j < n && (sql.charAt(j) == 'e' || sql.charAt(j) == 'E')) {
      int k = j + 1;
      if (k < n && (sql.charAt(k) == '+' || sql.charAt(k) == '-')) {
        k++;
      }
      if (k < n && digit(sql.charAt(k))) {
        j = k;
        while (j < n && digit(sql.charAt(j))) {
          j++;
        }
      }
    }
    return j;
  }

  /** The token at {@code k}, or a blank one past the end, so that a short statement reads as no match. */
  private static Token at(List<Token> t, int k) {
    return k >= 0 && k < t.size() ? t.get(k) : NONE;
  }

  private static Refusal unreadable(String problem) {
    return new Refusal(UNREADABLE, problem + " GateRook doesn't run what it can't read with certainty.", null);
  }

  private static boolean letter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  }

  private static boolean digit(char c) {
    return c >= '0' && c <= '9';
  }

  private static boolean hexDigit(int c) {
    return digit((char) c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  }
}
