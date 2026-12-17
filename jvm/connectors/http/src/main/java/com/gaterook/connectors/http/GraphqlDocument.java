package com.gaterook.connectors.http;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * A GraphQL document as the GraphQL tools judge it before anything is sent: a lexer and a recursive-descent parser of
 * the executable grammar of the GraphQL specification — operations and the {@code { … }} shorthand, fragments,
 * selection sets with aliases, fragment spreads and inline fragments, arguments, variables and their definitions with
 * types and default values, directives, lists and objects, strings with block strings and unicode escapes, comments
 * and commas. It checks the syntax and keeps only what a decision needs: each operation's type, name and place, and
 * the fields at the top of its selection set. Nothing is evaluated, expanded or validated against a schema: the
 * server does that.
 *
 * <p>Bounded for a hostile document: the caller gives its size limit (the call's request size, at most
 * {@link #MAX_BYTES}), checked in UTF-8 bytes before the first token; selection sets, lists, objects and list types
 * nest at most {@link #MAX_DEPTH} levels; the walk that names an operation's top fields through its fragments has a
 * budget. Lexing and parsing are linear in the document. Control characters other than tab and line breaks, and half
 * surrogate pairs, are refused anywhere, comments and strings included. Type system definitions (schema, type,
 * directive …) are refused: a request carries operations.
 */
final class GraphqlDocument {

  /** The largest document parsed, whatever the call's request size allows. */
  static final int MAX_BYTES = 256 * 1_024;
  /** Selection sets, lists, objects and list types nest at most this deep. */
  static final int MAX_DEPTH = 64;
  /** Top fields named per operation; a longer list ends with "…". */
  static final int MAX_ROOT_FIELDS = 100;
  /** Selections the walk through fragments visits at most (fragments that spread each other twice double it). */
  private static final int ROOT_FIELD_BUDGET = 10_000;

  private static final Set<String> TYPE_SYSTEM = Set.of("schema", "scalar", "type", "interface", "union", "enum",
      "input", "directive", "extend");

  /** The operation types of GraphQL. */
  enum Type {
    QUERY("query"), MUTATION("mutation"), SUBSCRIPTION("subscription");

    final String keyword;

    Type(String keyword) {
      this.keyword = keyword;
    }

    static Type of(String keyword) {
      for (Type t : values()) {
        if (t.keyword.equals(keyword)) {
          return t;
        }
      }
      return null;
    }
  }

  /**
   * One operation of the document.
   *
   * @param name       {@code null} for an anonymous operation, the {@code { … }} shorthand included
   * @param line       where its first token is, from 1
   * @param selections the top of its selection set
   */
  record Operation(Type type, String name, int line, int column, List<Selection> selections) {

    /** {@code mutation CreateRefund}, {@code query (anonymous)}: how an approver and an agent read it. */
    String label() {
      return type.keyword + (name == null ? " (anonymous)" : " " + name);
    }
  }

  /**
   * A selection at the top of an operation or a fragment: a field ({@code alias} or {@code null}), a fragment spread
   * (its name), or an inline fragment (its own top selections).
   */
  record Selection(String alias, String field, String spread, List<Selection> inline) {}

  /** Why a document isn't one the tools send. */
  enum Reason { SYNTAX, DEPTH, SIZE, OPERATION }

  /** A document refused, with where (line and column from 1; 0 when the reason isn't one place). */
  static final class Rejected extends Exception {
    private static final long serialVersionUID = 1L;

    final Reason reason;
    final int line;
    final int column;
    /** The document's UTF-8 size, for {@link Reason#SIZE}. */
    final long bytes;

    Rejected(Reason reason, String message, int line, int column, long bytes) {
      super(message, null, false, false);
      this.reason = reason;
      this.line = line;
      this.column = column;
      this.bytes = bytes;
    }

    /** "line 3, column 7", or {@code null}. */
    String where() {
      return line == 0 ? null : "line " + line + ", column " + column;
    }
  }

  private final List<Operation> operations;
  private final Map<String, List<Selection>> fragments;
  private final int comments;

  private GraphqlDocument(List<Operation> operations, Map<String, List<Selection>> fragments, int comments) {
    this.operations = List.copyOf(operations);
    this.fragments = fragments;
    this.comments = comments;
  }

  /**
   * Parses a document of at most {@code maxBytes} UTF-8 bytes (and never more than {@link #MAX_BYTES}).
   *
   * @throws Rejected when it is larger, isn't valid GraphQL, nests too deep, defines types, has no operation, or names
   *                  two operations or two fragments alike, or has an anonymous operation beside others
   */
  static GraphqlDocument parse(String source, long maxBytes) throws Rejected {
    long limit = Math.min(maxBytes, MAX_BYTES);
    long bytes = utf8Length(source);
    if (bytes > limit) {
      throw new Rejected(Reason.SIZE, "The GraphQL document has " + bytes + " bytes; at most " + limit
          + " are read.", 0, 0, bytes);
    }
    return new Parser(source).document();
  }

  /** The bytes of {@code s} in UTF-8; a half surrogate pair counts as the 3 bytes of a replacement. */
  static long utf8Length(String s) {
    long n = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x80) {
        n++;
      } else if (c < 0x800) {
        n += 2;
      } else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        n += 4;
        i++;
      } else {
        n += 3;
      }
    }
    return n;
  }

  List<Operation> operations() {
    return operations;
  }

  /** How many comments ({@code # …}) the document has: the server ignores them, an approver may not. */
  int comments() {
    return comments;
  }

  /**
   * The operation the server runs (GetOperation of the specification): the only one of the document, or the one
   * {@code operationName} names.
   */
  Operation operation(String operationName) throws Rejected {
    if (operationName == null) {
      if (operations.size() == 1) {
        return operations.getFirst();
      }
      throw new Rejected(Reason.OPERATION, "The document has " + operations.size() + " operations (" + names()
          + "): name the one to run in operationName.", 0, 0, 0);
    }
    for (Operation op : operations) {
      if (operationName.equals(op.name())) {
        return op;
      }
    }
    throw new Rejected(Reason.OPERATION, "The document has no operation named " + operationName + "; it has "
        + names() + ".", 0, 0, 0);
  }

  private String names() {
    List<String> out = new ArrayList<>();
    for (Operation op : operations) {
      if (out.size() == 10) {
        out.add("…");
        break;
      }
      out.add(op.label());
    }
    return String.join(", ", out);
  }

  /**
   * The fields an operation runs at its top, through its inline fragments and the fragments it spreads, in document
   * order ({@code createRefund}, {@code second: createRefund}): for a mutation, the mutations, which run one after
   * another. A spread of a fragment the document doesn't define is named as such (the server refuses it).
   */
  List<String> rootFields(Operation op) {
    List<String> out = new ArrayList<>();
    int[] budget = {ROOT_FIELD_BUDGET};
    collect(op.selections(), new HashSet<>(), out, budget);
    if (out.size() > MAX_ROOT_FIELDS || budget[0] < 0) {
      List<String> cut = new ArrayList<>(out.subList(0, Math.min(out.size(), MAX_ROOT_FIELDS)));
      cut.add("…");
      return cut;
    }
    return out;
  }

  private void collect(List<Selection> selections, Set<String> spreading, List<String> out, int[] budget) {
    for (Selection s : selections) {
      if (out.size() > MAX_ROOT_FIELDS || --budget[0] < 0) {
        return;
      }
      if (s.field() != null) {
        out.add(s.alias() == null ? s.field() : s.alias() + ": " + s.field());
      } else if (s.inline() != null) {
        collect(s.inline(), spreading, out, budget);
      } else {
        List<Selection> fragment = fragments.get(s.spread());
        if (fragment == null) {
          out.add("..." + s.spread() + " (not defined)");
        } else if (spreading.add(s.spread())) {
          collect(fragment, spreading, out, budget);
          spreading.remove(s.spread());
        }
      }
    }
  }

  // ── Lexer and parser ────────────────────────────────────────────────────────────────────────────────────────

  private enum Kind {
    EOF("<EOF>"), BANG("!"), DOLLAR("$"), AMP("&"), PAREN_L("("), PAREN_R(")"), SPREAD("..."), COLON(":"),
    EQUALS("="), AT("@"), BRACKET_L("["), BRACKET_R("]"), BRACE_L("{"), PIPE("|"), BRACE_R("}"), NAME("Name"),
    INT("Int"), FLOAT("Float"), STRING("String"), BLOCK_STRING("String");

    final String text;

    Kind(String text) {
      this.text = text;
    }
  }

  /** One pass over the source: the lexer reads a token ahead of the parser. */
  private static final class Parser {
    private final String src;
    private final int length;
    private final List<Operation> operations = new ArrayList<>();
    private final Map<String, List<Selection>> fragments = new LinkedHashMap<>();
    private int pos;
    private int line = 1;
    private int lineStart;
    private int comments;
    private int depth;

    private Kind kind;
    private int start;
    private int tokenLine;
    private int tokenColumn;
    private String value;

    Parser(String src) {
      this.src = src;
      this.length = src.length();
    }

    GraphqlDocument document() throws Rejected {
      advance();
      if (kind == Kind.EOF) {
        throw new Rejected(Reason.OPERATION, "The document is empty: it needs an operation.", 0, 0, 0);
      }
      while (kind != Kind.EOF) {
        definition();
      }
      if (operations.isEmpty()) {
        throw new Rejected(Reason.OPERATION, "The document has fragments but no operation to run.", 0, 0, 0);
      }
      Set<String> names = new HashSet<>();
      for (Operation op : operations) {
        if (op.name() == null && operations.size() > 1) {
          throw new Rejected(Reason.OPERATION, "An anonymous operation must be the only one in its document (line "
              + op.line() + ", column " + op.column() + ").", op.line(), op.column(), 0);
        }
        if (op.name() != null && !names.add(op.name())) {
          throw new Rejected(Reason.OPERATION, "Two operations are named " + op.name() + ".", op.line(),
              op.column(), 0);
        }
      }
      return new GraphqlDocument(operations, fragments, comments);
    }

    // ── Definitions ──

    private void definition() throws Rejected {
      int defLine = tokenLine;
      int defColumn = tokenColumn;
      if (kind == Kind.BRACE_L) {
        List<Selection> top = new ArrayList<>();
        selectionSet(top);
        operations.add(new Operation(Type.QUERY, null, defLine, defColumn, List.copyOf(top)));
        return;
      }
      boolean described = false;
      if (kind == Kind.STRING || kind == Kind.BLOCK_STRING) {
        // A description; the specification's executable descriptions allow one before an operation or a fragment.
        described = true;
        advance();
        defLine = tokenLine;
        defColumn = tokenColumn;
      }
      if (kind == Kind.NAME) {
        Type type = Type.of(value);
        if (type != null) {
          operation(type, defLine, defColumn);
          return;
        }
        if (value.equals("fragment")) {
          fragment();
          return;
        }
        if (TYPE_SYSTEM.contains(value)) {
          throw atToken(Reason.SYNTAX, "The document defines a schema (" + value + "): a request holds only "
              + "operations and fragments.");
        }
      }
      throw unexpected(described ? "Expected query, mutation, subscription or fragment after a description"
          : "Expected an operation (query, mutation, subscription or {) or a fragment");
    }

    private void operation(Type type, int defLine, int defColumn) throws Rejected {
      advance();
      String name = null;
      if (kind == Kind.NAME) {
        name = value;
        advance();
      }
      if (kind == Kind.PAREN_L) {
        variableDefinitions();
      }
      directives(false);
      List<Selection> top = new ArrayList<>();
      selectionSet(top);
      operations.add(new Operation(type, name, defLine, defColumn, List.copyOf(top)));
    }

    private void fragment() throws Rejected {
      int defLine = tokenLine;
      int defColumn = tokenColumn;
      advance();
      if (kind == Kind.NAME && value.equals("on")) {
        throw unexpected("Expected a fragment name (it can't be \"on\")");
      }
      String name = expectName();
      if (kind != Kind.NAME || !value.equals("on")) {
        throw unexpected("Expected \"on\" and the fragment's type");
      }
      advance();
      expectName();
      directives(false);
      List<Selection> top = new ArrayList<>();
      selectionSet(top);
      if (fragments.put(name, List.copyOf(top)) != null) {
        throw new Rejected(Reason.OPERATION, "Two fragments are named " + name + ".", defLine, defColumn, 0);
      }
    }

    private void variableDefinitions() throws Rejected {
      advance();
      do {
        expect(Kind.DOLLAR);
        expectName();
        expect(Kind.COLON);
        type();
        if (kind == Kind.EQUALS) {
          advance();
          value(true);
        }
        directives(true);
      } while (kind != Kind.PAREN_R);
      advance();
    }

    private void type() throws Rejected {
      if (kind == Kind.BRACKET_L) {
        enter();
        advance();
        type();
        expect(Kind.BRACKET_R);
        leave();
      } else {
        expectName();
      }
      if (kind == Kind.BANG) {
        advance();
      }
    }

    private void directives(boolean constant) throws Rejected {
      while (kind == Kind.AT) {
        advance();
        expectName();
        if (kind == Kind.PAREN_L) {
          arguments(constant);
        }
      }
    }

    private void arguments(boolean constant) throws Rejected {
      advance();
      do {
        expectName();
        expect(Kind.COLON);
        value(constant);
      } while (kind != Kind.PAREN_R);
      advance();
    }

    /** A selection set; {@code top} collects its selections, {@code null} below an operation's top. */
    private void selectionSet(List<Selection> top) throws Rejected {
      if (kind != Kind.BRACE_L) {
        throw unexpected("Expected \"{\"");
      }
      enter();
      advance();
      do {
        selection(top);
      } while (kind != Kind.BRACE_R);
      advance();
      leave();
    }

    private void selection(List<Selection> top) throws Rejected {
      if (kind == Kind.SPREAD) {
        advance();
        if (kind == Kind.NAME && !value.equals("on")) {
          String name = value;
          advance();
          directives(false);
          if (top != null) {
            top.add(new Selection(null, null, name, null));
          }
          return;
        }
        if (kind == Kind.NAME) {
          advance();
          expectName();
        }
        directives(false);
        List<Selection> inner = top == null ? null : new ArrayList<>();
        selectionSet(inner);
        if (top != null) {
          top.add(new Selection(null, null, null, List.copyOf(inner)));
        }
        return;
      }
      String first = expectName();
      String alias = null;
      String field = first;
      if (kind == Kind.COLON) {
        advance();
        alias = first;
        field = expectName();
      }
      if (kind == Kind.PAREN_L) {
        arguments(false);
      }
      directives(false);
      if (kind == Kind.BRACE_L) {
        selectionSet(null);
      }
      if (top != null) {
        top.add(new Selection(alias, field, null, null));
      }
    }

    /** A value; {@code constant} where a variable can't stand (default values, directives of variables). */
    private void value(boolean constant) throws Rejected {
      switch (kind) {
        case BRACKET_L -> {
          enter();
          advance();
          while (kind != Kind.BRACKET_R) {
            value(constant);
          }
          advance();
          leave();
        }
        case BRACE_L -> {
          enter();
          advance();
          while (kind != Kind.BRACE_R) {
            expectName();
            expect(Kind.COLON);
            value(constant);
          }
          advance();
          leave();
        }
        case INT, FLOAT, STRING, BLOCK_STRING, NAME -> advance();
        case DOLLAR -> {
          if (constant) {
            throw atToken(Reason.SYNTAX, "Unexpected variable in a constant value: a default value or a directive "
                + "of a variable can't use one.");
          }
          advance();
          expectName();
        }
        default -> throw unexpected("Expected a value");
      }
    }

    private void enter() throws Rejected {
      if (++depth > MAX_DEPTH) {
        throw atToken(Reason.DEPTH, "The document nests deeper than " + MAX_DEPTH + " levels.");
      }
    }

    private void leave() {
      depth--;
    }

    private void expect(Kind expected) throws Rejected {
      if (kind != expected) {
        throw unexpected("Expected \"" + expected.text + "\"");
      }
      advance();
    }

    private String expectName() throws Rejected {
      if (kind != Kind.NAME) {
        throw unexpected("Expected Name");
      }
      String name = value;
      advance();
      return name;
    }

    private Rejected unexpected(String expected) {
      return atToken(Reason.SYNTAX, expected + ", found " + found() + ".");
    }

    private String found() {
      return switch (kind) {
        case EOF -> "<EOF>";
        case NAME -> "Name \"" + shown(value) + "\"";
        case INT, FLOAT, STRING, BLOCK_STRING -> kind.text + " " + shown(src.substring(start, pos));
        default -> "\"" + kind.text + "\"";
      };
    }

    /** A token as an error quotes it: control characters as spaces, at most 32 characters. */
    private static String shown(String token) {
      StringBuilder out = new StringBuilder();
      for (int i = 0; i < token.length() && out.length() < 32; i++) {
        char c = token.charAt(i);
        out.append(c < 0x20 || c == 0x7F ? ' ' : c);
      }
      if (token.length() > 32) {
        if (Character.isHighSurrogate(out.charAt(out.length() - 1))) {
          out.setLength(out.length() - 1);
        }
        out.append('…');
      }
      return out.toString();
    }

    private Rejected atToken(Reason reason, String message) {
      return new Rejected(reason, message, tokenLine, tokenColumn, 0);
    }

    /** At index {@code i} of the line the lexer is on. */
    private Rejected at(int i, String message) {
      return new Rejected(Reason.SYNTAX, message, line, i - lineStart + 1, 0);
    }

    // ── Lexer ──

    private void advance() throws Rejected {
      skipIgnored();
      start = pos;
      tokenLine = line;
      tokenColumn = pos - lineStart + 1;
      value = null;
      if (pos >= length) {
        kind = Kind.EOF;
        return;
      }
      char c = src.charAt(pos);
      switch (c) {
        case '!' -> punctuator(Kind.BANG);
        case '$' -> punctuator(Kind.DOLLAR);
        case '&' -> punctuator(Kind.AMP);
        case '(' -> punctuator(Kind.PAREN_L);
        case ')' -> punctuator(Kind.PAREN_R);
        case ':' -> punctuator(Kind.COLON);
        case '=' -> punctuator(Kind.EQUALS);
        case '@' -> punctuator(Kind.AT);
        case '[' -> punctuator(Kind.BRACKET_L);
        case ']' -> punctuator(Kind.BRACKET_R);
        case '{' -> punctuator(Kind.BRACE_L);
        case '|' -> punctuator(Kind.PIPE);
        case '}' -> punctuator(Kind.BRACE_R);
        case '.' -> spread();
        case '"' -> string();
        default -> {
          if (c == '-' || digit(c)) {
            number();
          } else if (nameStart(c)) {
            name();
          } else {
            throw unexpectedCharacter(pos);
          }
        }
      }
    }

    /** White space, line breaks, commas, a byte order mark and comments. */
    private void skipIgnored() throws Rejected {
      while (pos < length) {
        char c = src.charAt(pos);
        if (c == ' ' || c == '\t' || c == ',' || c == 0xFEFF) {
          pos++;
        } else if (c == '\n') {
          newLine(pos + 1);
        } else if (c == '\r') {
          newLine(pos + 1 < length && src.charAt(pos + 1) == '\n' ? pos + 2 : pos + 1);
        } else if (c == '#') {
          comments++;
          pos++;
          while (pos < length && src.charAt(pos) != '\n' && src.charAt(pos) != '\r') {
            pos += sourceCharacter(pos, "a comment");
          }
        } else {
          return;
        }
      }
    }

    private void newLine(int next) {
      pos = next;
      line++;
      lineStart = next;
    }

    private void punctuator(Kind k) {
      pos++;
      kind = k;
    }

    private void spread() throws Rejected {
      if (pos + 2 < length && src.charAt(pos + 1) == '.' && src.charAt(pos + 2) == '.') {
        pos += 3;
        kind = Kind.SPREAD;
        return;
      }
      throw at(pos, "Unexpected character \".\": a fragment spread is \"...\".");
    }

    private void name() {
      int i = pos + 1;
      while (i < length && nameContinue(src.charAt(i))) {
        i++;
      }
      value = src.substring(pos, i);
      pos = i;
      kind = Kind.NAME;
    }

    /** IntValue or FloatValue: no leading zeros, and no digit, dot or letter right after one. */
    private void number() throws Rejected {
      int i = pos;
      boolean isFloat = false;
      if (src.charAt(i) == '-') {
        i++;
      }
      if (i < length && src.charAt(i) == '0') {
        i++;
        if (i < length && digit(src.charAt(i))) {
          throw at(i, "Invalid number: a digit after a leading 0.");
        }
      } else {
        i = digits(i);
      }
      if (i < length && src.charAt(i) == '.') {
        isFloat = true;
        i = digits(i + 1);
      }
      if (i < length && (src.charAt(i) == 'e' || src.charAt(i) == 'E')) {
        isFloat = true;
        i++;
        if (i < length && (src.charAt(i) == '+' || src.charAt(i) == '-')) {
          i++;
        }
        i = digits(i);
      }
      if (i < length && (src.charAt(i) == '.' || nameStart(src.charAt(i)))) {
        throw at(i, "Invalid number: " + character(i) + " can't follow it.");
      }
      pos = i;
      kind = isFloat ? Kind.FLOAT : Kind.INT;
    }

    private int digits(int i) throws Rejected {
      if (i >= length || !digit(src.charAt(i))) {
        throw at(Math.min(i, length), "Invalid number: expected a digit, found " + character(i) + ".");
      }
      while (i < length && digit(src.charAt(i))) {
        i++;
      }
      return i;
    }

    /** A string in double quotes, or a block string in three. */
    private void string() throws Rejected {
      if (pos + 2 < length && src.charAt(pos + 1) == '"' && src.charAt(pos + 2) == '"') {
        blockString();
        return;
      }
      int i = pos + 1;
      while (i < length) {
        char c = src.charAt(i);
        if (c == '"') {
          pos = i + 1;
          kind = Kind.STRING;
          return;
        }
        if (c == '\n' || c == '\r') {
          break;
        }
        i = c == '\\' ? escape(i) : i + sourceCharacter(i, "a string");
      }
      throw atToken(Reason.SYNTAX, "Unterminated string.");
    }

    /** {@code \"}, {@code \\}, {@code \/}, {@code \b}, {@code \f}, {@code \n}, {@code \r}, {@code \t} or unicode. */
    private int escape(int i) throws Rejected {
      if (i + 1 >= length) {
        throw atToken(Reason.SYNTAX, "Unterminated string.");
      }
      char e = src.charAt(i + 1);
      return switch (e) {
        case '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> i + 2;
        case 'u' -> unicode(i);
        default -> throw at(i, "Invalid escape sequence \\" + (e < 0x20 || e > 0x7E ? character(i + 1) : e)
            + " in a string.");
      };
    }

    /**
     * A unicode escape after a backslash: {@code u{1F600}} (one or more hex digits in braces, a Unicode scalar
     * value) or {@code u00E9} (four hex digits); a leading surrogate written with four digits must be followed by an
     * escaped trailing one ({@code uD83D} then {@code uDE00}).
     */
    private int unicode(int i) throws Rejected {
      int j = i + 2;
      if (j < length && src.charAt(j) == '{') {
        j++;
        int cp = 0;
        int count = 0;
        while (j < length && src.charAt(j) != '}') {
          int h = hex(src.charAt(j));
          if (h < 0) {
            break;
          }
          cp = cp * 16 + h;
          count++;
          if (cp > 0x10FFFF) {
            throw at(i, "Invalid Unicode escape: beyond U+10FFFF.");
          }
          j++;
        }
        if (j >= length || src.charAt(j) != '}' || count == 0) {
          throw at(i, "Invalid Unicode escape: \\u{ needs hex digits and }.");
        }
        if (cp >= 0xD800 && cp <= 0xDFFF) {
          throw at(i, "Invalid Unicode escape: a surrogate isn't a character.");
        }
        return j + 1;
      }
      int cp = hex4(i, j);
      j += 4;
      if (cp >= 0xD800 && cp <= 0xDBFF) {
        if (j + 1 < length && src.charAt(j) == '\\' && src.charAt(j + 1) == 'u') {
          int low = hex4(i, j + 2);
          if (low >= 0xDC00 && low <= 0xDFFF) {
            return j + 6;
          }
        }
        throw at(i, "Invalid Unicode escape: a leading surrogate needs an escaped trailing one after it.");
      }
      if (cp >= 0xDC00 && cp <= 0xDFFF) {
        throw at(i, "Invalid Unicode escape: a trailing surrogate without a leading one.");
      }
      return j;
    }

    private int hex4(int escapeAt, int j) throws Rejected {
      if (j + 4 > length) {
        throw at(escapeAt, "Invalid Unicode escape: \\u needs four hex digits.");
      }
      int cp = 0;
      for (int k = j; k < j + 4; k++) {
        int h = hex(src.charAt(k));
        if (h < 0) {
          throw at(escapeAt, "Invalid Unicode escape: \\u needs four hex digits.");
        }
        cp = cp * 16 + h;
      }
      return cp;
    }

    /** Anything but {@code """} until {@code """}; {@code \"""} stands for three quotes. */
    private void blockString() throws Rejected {
      int i = pos + 3;
      while (i < length) {
        char c = src.charAt(i);
        if (c == '"' && i + 2 < length && src.charAt(i + 1) == '"' && src.charAt(i + 2) == '"') {
          pos = i + 3;
          kind = Kind.BLOCK_STRING;
          return;
        }
        if (c == '\\' && i + 3 < length && src.charAt(i + 1) == '"' && src.charAt(i + 2) == '"'
            && src.charAt(i + 3) == '"') {
          i += 4;
        } else if (c == '\n') {
          i++;
          line++;
          lineStart = i;
        } else if (c == '\r') {
          i += i + 1 < length && src.charAt(i + 1) == '\n' ? 2 : 1;
          line++;
          lineStart = i;
        } else {
          i += sourceCharacter(i, "a block string");
        }
      }
      throw atToken(Reason.SYNTAX, "Unterminated block string.");
    }

    /** The length (1, or 2 for a surrogate pair) of the source character at {@code i}; control characters fail. */
    private int sourceCharacter(int i, String where) throws Rejected {
      char c = src.charAt(i);
      if (c < 0x20 && c != '\t') {
        throw at(i, "Invalid character " + character(i) + " in " + where + ".");
      }
      if (Character.isHighSurrogate(c) && i + 1 < length && Character.isLowSurrogate(src.charAt(i + 1))) {
        return 2;
      }
      if (Character.isSurrogate(c)) {
        throw at(i, "Invalid character " + character(i) + " in " + where + ": half a surrogate pair.");
      }
      return 1;
    }

    private Rejected unexpectedCharacter(int i) {
      char c = src.charAt(i);
      if (c == '\'') {
        return at(i, "Unexpected single quote: GraphQL strings are in double quotes (\").");
      }
      return at(i, "Unexpected character " + character(i) + ".");
    }

    /** The character at {@code i} as an error names it: {@code "x"}, {@code U+0007} or {@code <EOF>}. */
    private String character(int i) {
      if (i >= length) {
        return "<EOF>";
      }
      int cp = src.codePointAt(i);
      if (cp > 0x20 && cp < 0x7F) {
        return "\"" + (char) cp + "\"";
      }
      return String.format(Locale.ROOT, "U+%04X", cp);
    }

    private static boolean digit(char c) {
      return c >= '0' && c <= '9';
    }

    private static boolean nameStart(char c) {
      return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    }

    private static boolean nameContinue(char c) {
      return nameStart(c) || digit(c);
    }

    private static int hex(char c) {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
      }
      return -1;
    }
  }
}
