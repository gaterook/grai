package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Limits;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cloudflare_kv_change}: writes ({@code PUT …/storage/kv/namespaces/{id}/values/{key}}) or deletes
 * ({@code DELETE …/values/{key}}) one Workers KV value. A put sends {@code multipart/form-data} as Cloudflare's
 * reference does — the value as text and, when given, its metadata — with {@code expiration_ttl} in the query; it
 * replaces the key's value, metadata and expiration. The key is percent-encoded as one path segment, so a key that
 * needs encoding is written only to a namespace that URL-decodes the keys of its URLs.
 *
 * <p>The approver sees whether the key exists now, with its size, expiration and metadata, and the start of its value,
 * masked like an answer; the value of a key named like a credential ({@link KvRead#CREDENTIAL_KEY}) is never read. The
 * prepared state pins what the approval saw: existence, expiration, a hash of the metadata and, where the value may be
 * read, a hash of its first {@link #FINGERPRINT} bytes. The change runs only while Cloudflare still shows the same.
 */
final class KvChange extends Change {

  static final Set<String> ARGS = Set.of("connection", "action", "namespace", "key", "value", "expirationTtl",
      "metadata", "note");
  /** The largest value written, in UTF-8 bytes: what {@code cloudflare_kv} reads, far under KV's 25 MiB. */
  static final int MAX_VALUE = KvRead.MAX_VALUE;
  /** KV's limit for a key's metadata, as JSON. */
  static final int MAX_METADATA = 1_024;
  /** KV's shortest expiration, in seconds. */
  static final int MIN_TTL = 60;
  /** Ten years. */
  static final int MAX_TTL = 315_360_000;
  /** Bytes of the current value read for its hash; a longer value is pinned by its first bytes. */
  static final int FINGERPRINT = 1024 * 1024;
  /** Characters of the current value the approver sees. */
  static final int SHOWN = 1_000;
  static final String WRITTEN_NOTE = "KV is eventually consistent: other Cloudflare locations may serve the previous "
      + "value for up to 60 seconds.";
  private static final JsonMapper JSON = JsonMapper.builder().build();

  private final String action;
  private final KvNamespaces.Ref ref;
  private final String key;
  private final String value;
  private final Integer ttl;
  private final ObjectNode metadata;
  private final boolean credential;
  /** The namespace {@link #request} resolved: the context, the check before sending and the answer name it. */
  private KvNamespaces.Namespace namespace;

  private KvChange(String action, KvNamespaces.Ref ref, String key, String value, Integer ttl, ObjectNode metadata) {
    this.action = action;
    this.ref = ref;
    this.key = key;
    this.value = value;
    this.ttl = ttl;
    this.metadata = metadata;
    this.credential = KvRead.CREDENTIAL_KEY.matcher(key).matches();
  }

  /** @param limits the call's limits ({@code null} without them): the value fits its request size too */
  static KvChange parse(ObjectNode args, Limits limits) throws Refusal {
    Args.only(args, CloudflareTools.KV_CHANGE, ARGS);
    Args.note(args);
    String action = Args.choice(args, "action", Set.of("put", "delete"), null);
    if (action == null) {
      throw Refusal.badInput("The call names no action.", "Pass put or delete.");
    }
    KvNamespaces.Ref ref = KvNamespaces.Ref.parse(args, "namespace");
    if (ref == null) {
      throw Refusal.badInput("The call names no namespace.", "Pass its ID or title from cloudflare_kv view "
          + "namespaces.");
    }
    String key = Args.string(args, "key", 512);
    if (key == null) {
      throw Refusal.badInput("The call names no key.", null);
    }
    if (key.equals(".") || key.equals("..") || Call.utf8(key) > 512 || key.chars().anyMatch(Character::isWhitespace)) {
      throw Refusal.badInput("\"" + Args.abbreviate(key) + "\" isn't a KV key this tool writes: at most 512 bytes, "
          + "no spaces, and not . or ..", null);
    }
    if (action.equals("delete")) {
      for (String f : List.of("value", "expirationTtl", "metadata")) {
        if (args.hasNonNull(f)) {
          throw Refusal.badInput("delete takes only namespace and key; " + f + " belongs to put.", null);
        }
      }
      return new KvChange(action, ref, key, null, null, null);
    }
    JsonNode v = args.get("value");
    if (v == null || v.isNull()) {
      throw Refusal.badInput("put needs value: the text to store.", null);
    }
    if (!v.isString()) {
      throw Refusal.badInput("value must be text.", "Write values that aren't text with Wrangler or the dashboard.");
    }
    String value = v.asString();
    long bytes = Call.utf8(value);
    long max = limits == null ? MAX_VALUE : Math.min(MAX_VALUE, limits.maxRequestBytes());
    if (bytes > max) {
      throw Refusal.badInput("The value takes " + bytes + " bytes; cloudflare_kv_change writes at most " + max
          + " here.", "Write larger values with Wrangler or the dashboard.");
    }
    if (!OutputSanitizer.isClean(value)) {
      throw Refusal.badInput("value holds control or invisible characters, which an approver can't see.", "Write "
          + "such a value with Wrangler or the dashboard.");
    }
    Integer ttl = Args.integer(args, "expirationTtl", MIN_TTL, MAX_TTL);
    return new KvChange(action, ref, key, value, ttl, metadata(args.get("metadata")));
  }

  private static ObjectNode metadata(JsonNode n) throws Refusal {
    if (n == null || n.isNull()) {
      return null;
    }
    if (!(n instanceof ObjectNode o)) {
      throw Refusal.badInput("metadata must be a JSON object.", null);
    }
    long size = Call.utf8(JSON.writeValueAsString(o));
    if (size > MAX_METADATA) {
      throw Refusal.badInput("metadata takes " + size + " bytes as JSON; KV keeps at most " + MAX_METADATA + ".",
          null);
    }
    if (!clean(o)) {
      throw Refusal.badInput("metadata holds control or invisible characters.", null);
    }
    return o.deepCopy();
  }

  private static boolean clean(JsonNode n) {
    if (n.isString()) {
      return OutputSanitizer.isClean(n.asString());
    }
    if (n.isObject()) {
      for (Map.Entry<String, JsonNode> e : n.properties()) {
        if (!OutputSanitizer.isClean(e.getKey()) || !clean(e.getValue())) {
          return false;
        }
      }
    } else if (n.isArray()) {
      for (JsonNode item : n) {
        if (!clean(item)) {
          return false;
        }
      }
    }
    return true;
  }

  private boolean put() {
    return action.equals("put");
  }

  @Override
  String tool() {
    return CloudflareTools.KV_CHANGE;
  }

  @Override
  String what() {
    return "Workers KV";
  }

  @Override
  Classification classification(String connection) {
    ObjectNode facts = Answers.F.objectNode();
    facts.put("cloudflare.namespace", ref.text());
    facts.put("cloudflare.key", key);
    facts.put("cloudflare.action", "kv." + action);
    return Classification.mutation((put() ? "Writes KV key " + Args.abbreviate(key) + " in" : "Deletes KV key "
        + Args.abbreviate(key) + " from") + " namespace " + Args.abbreviate(ref.text()), facts);
  }

  @Override
  Request request(Call c) throws ConnectorException {
    namespace = KvNamespaces.resolve(c, ref);
    KvNamespaces.checkEncoding(namespace, key);
    CloudflareApi api = c.api();
    List<String> path = List.of("accounts", c.settings().accountId(), "storage", "kv", "namespaces", namespace.id(),
        "values", key);
    if (!put()) {
      return new Request("DELETE", api.uri(path, Map.of()), null);
    }
    Map<String, String> q = new LinkedHashMap<>();
    if (ttl != null) {
      q.put("expiration_ttl", String.valueOf(ttl));
    }
    String meta = metadata == null ? null : JSON.writeValueAsString(metadata);
    String boundary = boundary(value, meta);
    return new Request("PUT", api.uri(path, q), Answers.F.stringNode(form(boundary, value, meta)),
        "multipart/form-data; boundary=" + boundary);
  }

  /**
   * A boundary that neither part contains, made from the parts themselves, so the same call always gives the same
   * request.
   */
  static String boundary(String value, String metadata) {
    for (int salt = 0; ; salt++) {
      String b = "gaterook-" + sha256((salt + "\u0000" + value + "\u0000" + Objects.requireNonNullElse(metadata, ""))
          .getBytes(StandardCharsets.UTF_8)).substring(0, 32);
      if (!value.contains(b) && (metadata == null || !metadata.contains(b))) {
        return b;
      }
    }
  }

  /** The form of a put, as in Cloudflare's reference: the {@code value} field, then the {@code metadata} field. */
  static String form(String boundary, String value, String metadata) {
    StringBuilder b = new StringBuilder();
    b.append("--").append(boundary).append("\r\n");
    b.append("Content-Disposition: form-data; name=\"value\"\r\n\r\n");
    b.append(value).append("\r\n");
    if (metadata != null) {
      b.append("--").append(boundary).append("\r\n");
      b.append("Content-Disposition: form-data; name=\"metadata\"\r\n\r\n");
      b.append(metadata).append("\r\n");
    }
    b.append("--").append(boundary).append("--\r\n");
    return b.toString();
  }

  @Override
  Context context(Call c, Request r) throws ConnectorException {
    Observation now = observe(c);
    String where = namespace.text();
    if (!put() && !now.exists()) {
      return Context.unchanged("KV key " + Args.abbreviate(key) + " doesn't exist in namespace " + where + ", as "
          + "Cloudflare shows it now: nothing to delete.");
    }
    if (put() && now.exists() && now.value() != null && !now.cut() && now.expiration() == null && ttl == null
        && sha256(value.getBytes(StandardCharsets.UTF_8)).equals(now.valueHash())
        && Objects.equals(hash(metadata), now.metadataHash())) {
      return Context.unchanged("KV key " + Args.abbreviate(key) + " in namespace " + where + " already holds this "
          + "value" + (metadata == null ? ", without metadata" : " and metadata") + ", and doesn't expire: nothing "
          + "to write.");
    }
    List<Field> fields = List.of(new Field("Namespace", where), new Field("Key", key));
    List<Field> impact = new ArrayList<>();
    impact.add(new Field("Now", now.describe()));
    if (now.value() != null) {
      impact.add(new Field("Value now", excerpt(now)));
    }
    if (now.metadata() != null) {
      impact.add(new Field("Metadata now", shown(now.metadata())));
    }
    impact.add(new Field("After", put() ? after() : "deleted"));
    List<String> warnings = new ArrayList<>();
    if (credential) {
      warnings.add(Args.abbreviate(key) + " is named like a credential: GateRook doesn't read or show its current "
          + "value.");
    }
    if (put() && now.exists()) {
      List<String> lost = new ArrayList<>();
      if (now.metadata() != null && metadata == null) {
        lost.add("its metadata");
      }
      if (now.expiration() != null && ttl == null) {
        lost.add("its expiration, so it no longer expires");
      }
      warnings.add("Replaces the value of " + Args.abbreviate(key) + (lost.isEmpty() ? "." : ", and removes "
          + String.join(" and ", lost) + "."));
    }
    if (!put()) {
      warnings.add("Deletes " + Args.abbreviate(key) + ": Workers that read it get null.");
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("cloudflare.namespace", namespace.title().isEmpty() ? namespace.id() : namespace.title());
    facets.put("cloudflare.action", "kv." + action);
    return new Context("KV namespace " + where, (put() ? "Write KV key " + Args.abbreviate(key) + " in "
        : "Delete KV key " + Args.abbreviate(key) + " from ") + where, fields, impact, warnings, facets,
        now.state(namespace.id(), key));
  }

  @Override
  void stillCurrent(Call c, Request r, JsonNode state) throws ConnectorException {
    if (state == null || !state.path("exists").isBoolean() || !namespace.id().equals(state.path("namespace")
        .asString(null)) || !key.equals(state.path("key").asString(null))) {
      throw ConnectorException.denied("GateRook has no record of what this change was approved against. Not "
          + "executed: call cloudflare_kv_change again.");
    }
    ObjectNode now = observe(c).state(namespace.id(), key);
    if (!now.equals(state)) {
      throw ConnectorException.denied("KV key " + Args.abbreviate(key) + " changed after the approval ("
          + difference(state, now) + "). Not executed: read it again and ask for a new approval.");
    }
  }

  private static String difference(JsonNode then, JsonNode now) {
    if (then.path("exists").asBoolean() != now.path("exists").asBoolean()) {
      return now.path("exists").asBoolean() ? "it exists now" : "it was deleted";
    }
    if (!then.path("value").equals(now.path("value")) || !then.path("cut").equals(now.path("cut"))) {
      return "its value changed";
    }
    if (!then.path("metadata").equals(now.path("metadata"))) {
      return "its metadata changed";
    }
    if (!then.path("expiration").equals(now.path("expiration"))) {
      return "its expiration changed";
    }
    return "Cloudflare shows it differently";
  }

  @Override
  ToolResult answer(Call c, Request r, CloudflareApi.Answer a) {
    ObjectNode s = Answers.envelope(c, "kv." + action);
    s.set("namespace", namespace.node());
    s.put("request", r.method() + " " + c.api().relative(r.uri()));
    ObjectNode item = Answers.F.objectNode().put("key", key);
    if (put()) {
      item.put("bytes", Call.utf8(value));
      if (ttl != null) {
        item.put("expirationTtl", ttl);
      }
      if (metadata != null) {
        item.set("metadata", metadata.deepCopy());
      }
    } else {
      item.put("deleted", true);
    }
    s.set("item", item);
    return Answers.answer(c, "KV key " + (put() ? "written" : "deleted") + " · " + Args.abbreviate(namespace.text())
        + " · " + c.cfg().name(), s, List.of(WRITTEN_NOTE));
  }

  /**
   * What Cloudflare shows of the key now: whether it exists, its expiration and metadata (from the list of keys, which
   * holds no values) and, unless the key is named like a credential, the first bytes of its value.
   *
   * @param value {@code null} when the value wasn't read: the key doesn't exist or is named like a credential
   */
  private record Observation(boolean exists, Long expiration, JsonNode metadata, byte[] value, boolean cut,
      boolean read) {

    String valueHash() {
      return value == null ? null : sha256(value);
    }

    String metadataHash() {
      return hash(metadata);
    }

    /** What must still hold when the change runs; numbers as text, so that it compares after any round trip. */
    ObjectNode state(String namespace, String key) {
      ObjectNode s = Answers.F.objectNode().put("namespace", namespace).put("key", key).put("exists", exists);
      text(s, "expiration", expiration == null ? null : String.valueOf(expiration));
      text(s, "metadata", metadataHash());
      text(s, "value", valueHash());
      s.put("read", read);
      s.put("cut", cut);
      return s;
    }

    private static void text(ObjectNode s, String field, String v) {
      if (v == null) {
        s.putNull(field);
      } else {
        s.put(field, v);
      }
    }

    String describe() {
      if (!exists) {
        return "doesn't exist";
      }
      StringBuilder b = new StringBuilder("exists");
      if (value != null) {
        b.append(" · ").append(cut ? "more than " + (FINGERPRINT >> 20) + " MiB" : String.format(Locale.ROOT,
            "%,d bytes", value.length));
      } else if (!read) {
        b.append(" · value not read: the key is named like a credential");
      }
      b.append(expiration == null ? " · doesn't expire" : " · expires " + Instant.ofEpochSecond(expiration));
      return b.toString();
    }
  }

  private Observation observe(Call c) throws ConnectorException {
    CloudflareApi api = c.api();
    String a = c.settings().accountId();
    Map<String, String> q = new LinkedHashMap<>();
    q.put("prefix", key);
    q.put("limit", "10");
    JsonNode entry = null;
    // Keys are listed in the order of their UTF-8 bytes, so the key itself, if it exists, leads those it prefixes.
    for (JsonNode k : api.get(c, api.uri(List.of("accounts", a, "storage", "kv", "namespaces", namespace.id(),
        "keys"), q), "Workers KV").result()) {
      if (key.equals(k.path("name").asString(null))) {
        entry = k;
        break;
      }
    }
    Long listed = entry != null && entry.path("expiration").canConvertToLong() ? entry.path("expiration").asLong()
        : null;
    JsonNode meta = entry == null || entry.path("metadata").isMissingNode() || entry.path("metadata").isNull() ? null
        : entry.get("metadata").deepCopy();
    if (credential) {
      return new Observation(entry != null, listed, meta, null, false, false);
    }
    CloudflareApi.Raw raw;
    try {
      raw = api.raw(c, api.uri("accounts", a, "storage", "kv", "namespaces", namespace.id(), "values", key),
          FINGERPRINT, "Workers KV");
    } catch (CloudflareApi.CloudflareException e) {
      if (e.status == 404) {
        return new Observation(false, null, null, null, false, true);
      }
      throw e;
    }
    Long expiration = raw.expiration() != null && raw.expiration().matches("\\d{1,15}")
        ? Long.valueOf(raw.expiration()) : listed;
    return new Observation(true, expiration, meta, raw.bytes(), raw.truncated(), true);
  }

  /** The start of the current value for the approver: JSON masked like an answer, invisible characters escaped. */
  private static String excerpt(Observation now) {
    String text = KvRead.utf8(now.value(), now.cut());
    if (text == null) {
      return "binary: not shown";
    }
    String t = text.strip();
    if (!now.cut() && (t.startsWith("{") || t.startsWith("["))) {
      try {
        JsonNode json = JSON.readTree(t);
        if (json.isContainer()) {
          Redactor.redact(json);
          text = json.toString();
        }
      } catch (JacksonException e) {
        // Not JSON after all: shown as text.
      }
    }
    return cut(OutputSanitizer.sanitize(text), SHOWN);
  }

  private static String shown(JsonNode metadata) {
    JsonNode copy = metadata.deepCopy();
    Redactor.redact(copy);
    return cut(OutputSanitizer.sanitize(copy.toString()), 500);
  }

  private String after() {
    StringBuilder b = new StringBuilder(String.format(Locale.ROOT, "%,d bytes of text", Call.utf8(value)));
    b.append(ttl == null ? " · doesn't expire" : " · expires " + ttl + " s after the write");
    b.append(metadata == null ? " · no metadata" : " · metadata " + shown(metadata));
    return b.toString();
  }

  private static String cut(String s, int max) {
    if (s.length() <= max) {
      return s;
    }
    int end = Character.isHighSurrogate(s.charAt(max - 1)) ? max - 1 : max;
    return s.substring(0, end) + "… (" + String.format(Locale.ROOT, "%,d", s.length()) + " characters)";
  }

  static String hash(JsonNode metadata) {
    return metadata == null ? null : sha256(JSON.writeValueAsString(metadata).getBytes(StandardCharsets.UTF_8));
  }

  static String sha256(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is missing", e);
    }
  }
}
