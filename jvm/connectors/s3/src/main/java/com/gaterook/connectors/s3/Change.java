package com.gaterook.connectors.s3;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connectors.support.OutputSanitizer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.SortedMap;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One change on one object, as a person approves it and as it runs: {@code s3_put_object} ({@code PutObject} with
 * the text as its body), {@code s3_put_object_tags} ({@code PutObjectTagging}: the whole new tag set as XML),
 * {@code s3_copy_object} ({@code CopyObject}: {@code PUT} with {@code x-amz-copy-source}) or {@code s3_delete_object}
 * ({@code DeleteObject}). It is built from the call's arguments and the connection's settings alone, so
 * {@code describeAction} shows the exact request without I/O and {@code execute} builds it again and compares it with
 * the approved {@link #payload} before anything is sent. ({@link BatchDelete} is the same for several objects.)
 *
 * @param content the text of a put, or {@code null}
 * @param tags    the new tag set of {@code s3_put_object_tags}, or {@code null}
 */
record Change(String tool, S3Request request, String bucket, String key, String sourceBucket, String sourceKey,
    String sourceVersionId, String versionId, String content, SortedMap<String, String> tags) {

  /** A put's body never exceeds this, whatever the endpoint's request size. */
  static final long MAX_PUT_BYTES = 5L * 1024 * 1024;
  /** The approval shows a body up to this size, and its SHA-256 beyond it. */
  static final int SHOWN_BODY = 64 * 1024;
  static final String DEFAULT_TYPE = "text/plain; charset=utf-8";
  /** The namespace of S3's request bodies. */
  static final String XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/";
  private static final Pattern ETAG = Pattern.compile("^\"?[\\x21\\x23-\\x7e]{1,1022}\"?$");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /**
   * The change a call asks for, checked: buckets on the connection's list, keys and metadata {@link Names} accepts, a
   * text body within {@code maxRequestBytes} (the endpoint's request size; {@code 0}: unknown, not checked here).
   */
  static Change of(String tool, JsonNode a, S3Settings s, long maxRequestBytes) throws Refusal {
    return switch (tool) {
      case S3Tools.PUT_OBJECT -> put(a, s, maxRequestBytes);
      case S3Tools.PUT_OBJECT_TAGS -> putTags(a, s, maxRequestBytes);
      case S3Tools.COPY_OBJECT -> copy(a, s);
      case S3Tools.DELETE_OBJECT -> delete(a, s);
      default -> throw new Refusal("unknown-tool", tool + " doesn't change one object.", null);
    };
  }

  private static Change put(JsonNode a, S3Settings s, long maxRequestBytes) throws Refusal {
    String bucket = Args.bucket(a, "bucket", s);
    String key = Args.key(a, "key", true);
    String content = Args.text(a, "content");
    String encoded = Args.text(a, "base64");
    boolean binary = encoded != null;
    if (content == null && !binary || content != null && binary) {
      throw Refusal.badArgument("s3_put_object requires exactly one of content or base64");
    }
    long max = maxRequestBytes > 0 ? Math.min(maxRequestBytes, MAX_PUT_BYTES) : MAX_PUT_BYTES;
    byte[] body;
    if (binary) {
      if (encoded.length() > 4 * ((max + 2) / 3)) throw Refusal.badArgument("The binary upload is too large");
      try {
        body = java.util.Base64.getDecoder().decode(encoded);
      } catch (IllegalArgumentException e) {
        throw Refusal.badArgument("Supply canonical base64 for the object bytes");
      }
      if (!java.util.Base64.getEncoder().encodeToString(body).equals(encoded)) {
        throw Refusal.badArgument("Supply canonical base64 for the object bytes");
      }
      content = "Base64: " + encoded;
    } else {
      if (!wellFormed(content)) throw Refusal.badArgument("The content isn't valid Unicode");
      body = content.getBytes(StandardCharsets.UTF_8);
    }
    if (body.length > max) {
      throw new Refusal("too-large", "The content has " + String.format(Locale.US, "%,d", body.length)
          + " bytes; a request may have " + String.format(Locale.US, "%,d", max) + " on this endpoint.",
          "Write a smaller object.");
    }
    String type = Args.text(a, "contentType");
    type = type == null || type.isBlank() ? (binary ? "application/octet-stream" : DEFAULT_TYPE) : type;
    String problem = binary ? (Names.mediaType(type) ? null : "Invalid content type") : Names.contentTypeProblem(type);
    if (problem != null) {
      throw Refusal.badArgument(problem);
    }
    S3Request r = S3Request.of("PutObject", "PUT", bucket, key).header("content-type", type).withBody(body);
    r = withMetadata(r, Args.metadata(a));
    boolean overwrite = Args.flag(a, "overwrite", true);
    String ifMatch = Args.text(a, "ifMatch");
    if (ifMatch != null && !ifMatch.isEmpty()) {
      if (!overwrite) {
        throw Refusal.badArgument("Give overwrite false or ifMatch, not both: one creates, the other replaces");
      }
      if (!ETAG.matcher(ifMatch).matches()) {
        throw Refusal.badArgument("ifMatch must be the object's ETag, as s3_head_object shows it");
      }
      r = r.header("if-match", ifMatch.startsWith("\"") ? ifMatch : "\"" + ifMatch + "\"");
    }
    if (!overwrite) {
      r = r.header("if-none-match", "*");
    }
    return new Change(S3Tools.PUT_OBJECT, r, bucket, key, null, null, null, null, content, null);
  }

  /**
   * {@code PUT /key?tagging} with the whole new tag set and its {@code Content-MD5}, which S3 requires of this request
   * and every S3-compatible service takes; an empty set removes every tag.
   */
  private static Change putTags(JsonNode a, S3Settings s, long maxRequestBytes) throws Refusal {
    String bucket = Args.bucket(a, "bucket", s);
    String key = Args.key(a, "key", false);
    String version = Args.version(a, "versionId");
    SortedMap<String, String> tags = Args.tags(a, "tags");
    StringBuilder xml = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging xmlns=\"")
        .append(XMLNS).append("\">\n  <TagSet>\n");
    tags.forEach((name, value) -> xml.append("    <Tag><Key>").append(S3Xml.escape(name)).append("</Key><Value>")
        .append(S3Xml.escape(value)).append("</Value></Tag>\n"));
    xml.append("  </TagSet>\n</Tagging>\n");
    byte[] body = xml.toString().getBytes(StandardCharsets.UTF_8);
    if (maxRequestBytes > 0 && body.length > maxRequestBytes) {
      throw new Refusal("too-large", "The tag set has " + String.format(Locale.US, "%,d", body.length) + " bytes; a "
          + "request may have " + String.format(Locale.US, "%,d", maxRequestBytes) + " on this endpoint.", null);
    }
    S3Request r = S3Request.of("PutObjectTagging", "PUT", bucket, key).param("tagging", "")
        .header("content-md5", S3Request.md5(body)).header("content-type", "application/xml").withBody(body);
    if (version != null) {
      r = r.param("versionId", version);
    }
    return new Change(S3Tools.PUT_OBJECT_TAGS, r, bucket, key, null, null, null, version, null,
        Collections.unmodifiableSortedMap(tags));
  }

  private static Change copy(JsonNode a, S3Settings s) throws Refusal {
    String sourceBucket = Args.bucket(a, "sourceBucket", s);
    String sourceKey = Args.key(a, "sourceKey", false);
    String sourceVersion = Args.version(a, "sourceVersionId");
    String bucket = Args.bucket(a, "bucket", s);
    String key = Args.key(a, "key", true);
    String type = Args.text(a, "contentType");
    if (type != null && type.isBlank()) {
      type = null;
    }
    if (type != null && !Names.mediaType(type)) {
      throw Refusal.badArgument("contentType must be a media type such as text/csv or image/png");
    }
    Map<String, String> metadata = Args.metadata(a);
    boolean replace = type != null || metadata != null;
    if (sourceBucket.equals(bucket) && sourceKey.equals(key) && sourceVersion == null && !replace) {
      throw Refusal.badArgument("This copies the object onto itself and changes nothing: give contentType or "
          + "metadata to replace them, or another key");
    }
    String source = sourceBucket + "/" + Names.path(sourceKey)
        + (sourceVersion == null ? "" : "?versionId=" + Names.query(sourceVersion));
    S3Request r = S3Request.of("CopyObject", "PUT", bucket, key).header("x-amz-copy-source", source);
    if (replace) {
      r = r.header("x-amz-metadata-directive", "REPLACE");
      if (type != null) {
        r = r.header("content-type", type);
      }
      r = withMetadata(r, metadata);
    }
    return new Change(S3Tools.COPY_OBJECT, r, bucket, key, sourceBucket, sourceKey, sourceVersion, null, null, null);
  }

  private static Change delete(JsonNode a, S3Settings s) throws Refusal {
    String bucket = Args.bucket(a, "bucket", s);
    String key = Args.key(a, "key", false);
    String version = Args.version(a, "versionId");
    S3Request r = S3Request.of("DeleteObject", "DELETE", bucket, key);
    if (version != null) {
      r = r.param("versionId", version);
    }
    return new Change(S3Tools.DELETE_OBJECT, r, bucket, key, null, null, null, version, null, null);
  }

  private static S3Request withMetadata(S3Request r, Map<String, String> metadata) {
    S3Request out = r;
    if (metadata != null) {
      for (Map.Entry<String, String> m : metadata.entrySet()) {
        out = out.header("x-amz-meta-" + m.getKey(), m.getValue());
      }
    }
    return out;
  }

  private static boolean wellFormed(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        i++;
      } else if (Character.isSurrogate(c)) {
        return false;
      }
    }
    return true;
  }

  /** {@code put}, {@code tag}, {@code copy} or {@code delete}. */
  String operation() {
    return switch (tool) {
      case S3Tools.PUT_OBJECT -> "put";
      case S3Tools.PUT_OBJECT_TAGS -> "tag";
      case S3Tools.COPY_OBJECT -> "copy";
      default -> "delete";
    };
  }

  /** What Activity and the approval list say the change does. */
  String reason() {
    String version = versionId == null ? "" : " (version " + Names.shown(versionId) + ")";
    return switch (tool) {
      case S3Tools.PUT_OBJECT -> "Writes " + Names.shown(bucket) + "/" + Names.shown(key);
      case S3Tools.PUT_OBJECT_TAGS -> (tags.isEmpty() ? "Removes every tag of " : "Replaces the tags of ")
          + Names.shown(bucket) + "/" + Names.shown(key) + version;
      case S3Tools.COPY_OBJECT -> "Copies " + Names.shown(sourceBucket) + "/" + Names.shown(sourceKey) + " to "
          + Names.shown(bucket) + "/" + Names.shown(key);
      default -> "Deletes " + Names.shown(bucket) + "/" + Names.shown(key) + version;
    };
  }

  ObjectNode facts() {
    ObjectNode f = F.objectNode().put("operation", operation()).put("bucket", bucket).put("key", Names.shown(key));
    if (sourceBucket != null) {
      f.put("sourceBucket", sourceBucket).put("sourceKey", Names.shown(sourceKey));
    }
    if (tags != null) {
      f.put("tags", tags.size());
    }
    return f;
  }

  /**
   * The canonical request a person approves and {@code execute} compares: the method, the URL, the headers GateRook
   * sets (signing headers and {@code x-amz-expected-bucket-owner} aside: they only narrow what S3 accepts), the
   * body's SHA-256 and size.
   */
  ObjectNode payload(URI uri) {
    ObjectNode p = F.objectNode();
    p.put("tool", tool);
    p.put("method", request.method());
    p.put("url", uri.toString());
    ObjectNode h = p.putObject("headers");
    request.headers().forEach(h::put);
    p.put("bodySha256", request.bodySha256());
    p.put("bodyBytes", request.body() == null ? 0 : request.body().length);
    return p;
  }

  /**
   * The approver's view: the HTTP request as it goes out, the signature masked, the body as text when it is at most
   * {@link #SHOWN_BODY} bytes and its SHA-256 otherwise.
   *
   * @param owner      the expected bucket owner when it is known without I/O, or {@code null}
   * @param impact     what the object holds now, if {@code prepare} looked, else {@code null}
   */
  ActionPreview preview(ConnectionConfig cfg, S3Settings s, URI uri, String owner, Impact impact) {
    String body = content != null ? content : tags != null ? new String(request.body(), StandardCharsets.UTF_8)
        : null;
    String text = httpText(request, uri, owner, sourceBucket != null, s, body);
    int bytes = request.body() == null ? 0 : request.body().length;
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Bucket", bucket));
    fields.add(new Field("Key", key));
    if (sourceBucket != null) {
      fields.add(new Field("Source", sourceBucket + "/" + sourceKey + (sourceVersionId == null ? ""
          : " (version " + sourceVersionId + ")")));
    }
    if (versionId != null) {
      fields.add(new Field("Version", versionId));
    }
    if (content != null) {
      fields.add(new Field("Size", String.format(Locale.US, "%,d bytes", bytes)));
      fields.add(new Field("Content type", request.headers().get("content-type")));
    }
    if (tags != null) {
      fields.add(new Field("Tags", tags.isEmpty() ? "None: every tag is removed" : describe(tags)));
    }
    fields.add(new Field("Identity", s.identity()));
    List<Field> impactFields = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    String target = Names.shown(bucket) + "/" + Names.shown(key);
    switch (tool) {
      case S3Tools.PUT_OBJECT_TAGS -> {
        warnings.add(tags.isEmpty() ? "Removes every tag of " + target + "." : "Replaces every tag of " + target
            + ": a tag that isn't listed is removed.");
        if (impact != null && impact.known() && !impact.exists()) {
          impactFields.add(new Field("Object", "There is no " + (versionId == null ? "object" : "such version")
              + " at " + target + " now: S3 refuses the change"));
        } else if (impact != null && impact.tags() != null) {
          impactFields.add(new Field("Tags now", impact.tags().isEmpty() ? "None" : describe(impact.tags())));
          impactFields.add(new Field("Tags after", tags.isEmpty() ? "None" : describe(tags)));
          impactFields.add(new Field("Changes", changes(impact.tags(), tags)));
        } else {
          impactFields.add(new Field("Tags now", "Not known: GateRook couldn't read them"));
        }
      }
      case S3Tools.PUT_OBJECT -> {
        if (request.headers().containsKey("if-none-match")) {
          impactFields.add(new Field("Object", "Created; nothing changes if " + target + " exists"));
        } else if (impact != null && impact.exists()) {
          impactFields.add(new Field("Object", "Replaces " + impact.describe()));
          warnings.add("Replaces the object at " + target + ".");
        } else {
          impactFields.add(new Field("Object", impact != null && impact.known() ? "Created: there is no object at "
              + target + " now" : "Created, or replaced if " + target + " exists"));
        }
      }
      case S3Tools.COPY_OBJECT -> {
        if (impact != null && impact.source() != null) {
          impactFields.add(new Field("Copied", impact.source()));
        }
        if (impact != null && impact.exists()) {
          impactFields.add(new Field("Object", "Replaces " + impact.describe()));
          warnings.add("Replaces the object at " + target + ".");
        } else {
          impactFields.add(new Field("Object", impact != null && impact.known() ? "Created: there is no object at "
              + target + " now" : "Created, or replaced if " + target + " exists"));
        }
      }
      default -> {
        if (versionId != null) {
          warnings.add("Deletes this version of " + target + " permanently.");
        } else {
          warnings.add("Deletes " + target + ". A versioned bucket keeps its earlier versions behind a delete "
              + "marker.");
        }
        if (impact != null && impact.known()) {
          impactFields.add(new Field("Object", impact.exists() ? "Deletes " + impact.describe()
              : "There is no object at " + target + " now"));
        }
      }
    }
    impactFields.add(new Field("Retried", "No: a request whose answer is lost is reported as unknown"));
    if (s.aws() && !s.generatedPolicy()) {
      warnings.add("AWS doesn't limit this change to " + target + ": the credentials' own permissions apply.");
    } else if (!s.aws()) {
      impactFields.add(new Field("Limited by", "The access key's own permissions on " + s.target()));
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("operation", operation());
    facets.put("bucket", bucket);
    facets.put("key", Names.shown(key));
    String summary = tool + " on " + cfg.name() + ": " + request.method() + " " + target;
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, cfg.name() + " · " + s.target()
            + " · " + bucket, summary.length() <= 120 ? summary : summary.substring(0, 119) + "…")
        .withFields(fields)
        .withImpact(impactFields)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(payload(uri));
  }

  /**
   * The approver's view of {@code request} as it goes out: method and URL, the headers GateRook sets, the expected
   * bucket owner when it is known without I/O, the body's length and SHA-256, the signature masked, then the body as
   * text up to {@link #SHOWN_BODY} bytes and its SHA-256 beyond.
   *
   * @param copy     whether the source's owner is expected too
   * @param bodyText the body as text, or {@code null} for none
   */
  static String httpText(S3Request request, URI uri, String owner, boolean copy, S3Settings s, String bodyText) {
    StringBuilder text = new StringBuilder();
    text.append(request.method()).append(' ').append(uri).append('\n');
    request.headers().forEach((name, value) -> text.append(name).append(": ").append(value).append('\n'));
    if (owner != null) {
      text.append("x-amz-expected-bucket-owner: ").append(owner).append('\n');
      if (copy) {
        text.append("x-amz-source-expected-bucket-owner: ").append(owner).append('\n');
      }
    }
    int bytes = request.body() == null ? 0 : request.body().length;
    if (request.body() != null) {
      text.append("content-length: ").append(bytes).append('\n');
    }
    text.append("x-amz-content-sha256: ").append(request.bodySha256()).append('\n');
    text.append("authorization: AWS4-HMAC-SHA256 ‹masked› (").append(s.identity()).append(")\n");
    if (bodyText != null) {
      text.append('\n');
      text.append(bytes <= SHOWN_BODY ? bodyText : "‹" + String.format(Locale.US, "%,d", bytes) + " bytes, "
          + "SHA-256 " + request.bodySha256() + ": longer than an approval shows›");
    }
    return text.toString();
  }

  /** {@code env=test, owner=data-team}: tags as an approval names them, invisible characters made visible. */
  static String describe(SortedMap<String, String> tags) {
    List<String> pairs = new ArrayList<>();
    tags.forEach((name, value) -> pairs.add(OutputSanitizer.sanitize(name) + "=" + OutputSanitizer.sanitize(value)));
    return String.join(", ", pairs);
  }

  /**
   * What the new tag set changes. A tag named like a secret is never compared: its current value is masked, and
   * saying whether it stays would tell what it is.
   */
  static String changes(SortedMap<String, String> now, SortedMap<String, String> after) {
    List<String> out = new ArrayList<>();
    for (Map.Entry<String, String> t : after.entrySet()) {
      String name = OutputSanitizer.sanitize(t.getKey());
      String before = now.get(t.getKey());
      if (before == null) {
        out.add("adds " + name);
      } else if (Names.secretName(t.getKey())) {
        out.add("sets " + name + " (its current value is masked)");
      } else if (!before.equals(t.getValue())) {
        out.add(name + ": " + OutputSanitizer.sanitize(before) + " → " + OutputSanitizer.sanitize(t.getValue()));
      }
    }
    for (String name : now.keySet()) {
      if (!after.containsKey(name)) {
        out.add("removes " + OutputSanitizer.sanitize(name));
      }
    }
    return out.isEmpty() ? "None: the object has exactly these tags now" : String.join("; ", out);
  }

  /**
   * What {@code prepare} found at the target before the approval: whether an object is there, and what.
   *
   * @param known  whether the look succeeded
   * @param source a copy's source as found, or {@code null}
   * @param tags   the object's tags as read before {@code s3_put_object_tags}, secrets' values masked, or {@code null}
   */
  record Impact(boolean known, boolean exists, String size, String type, String modified, String source,
      SortedMap<String, String> tags) {

    static final Impact UNKNOWN = new Impact(false, false, null, null, null, null, null);

    String describe() {
      StringBuilder out = new StringBuilder(size == null ? "the object" : size);
      if (type != null && !type.isBlank()) {
        out.append(" of ").append(type);
      }
      if (modified != null) {
        out.append(", modified ").append(modified);
      }
      return out.toString();
    }

    Impact withSource(String value) {
      return new Impact(known, exists, size, type, modified, value, tags);
    }
  }
}
