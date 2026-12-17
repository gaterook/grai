package com.gaterook.connectors.s3;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connectors.support.OutputSanitizer;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.w3c.dom.Element;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code s3_delete_objects}: one {@code DeleteObjects} request ({@code POST /?delete}) for up to {@value #MAX_KEYS}
 * keys of one bucket, as a person approves it and as it runs. The body lists the keys, no version ids and no
 * {@code Quiet} element, so S3 answers in its verbose mode with what it deleted and what failed, key by key. Like a
 * {@link Change}, it is built from the call and the connection alone: the approval shows the exact request without
 * I/O and {@code execute} builds it again and compares it with the approved {@link #payload} first.
 *
 * <p>S3 requires {@code Content-MD5} or an {@code x-amz-checksum-*} header of this request. GateRook sends
 * {@code Content-MD5}: S3's reference still names it as the header general purpose buckets require, and every
 * S3-compatible service in docs/s3.md takes it, while several of them have taken the newer checksum headers late or not
 * at all. MD5 guards against damage in transit only; the signature covers the body's SHA-256.
 *
 * @param keys the keys in the order of the call
 */
record BatchDelete(S3Request request, String bucket, List<String> keys) {

  static final int MAX_KEYS = 100;
  /** Most of an answer read: 100 keys of 1,024 bytes, escaped, with their details. */
  static final long MAX_ANSWER = 1024 * 1024;
  /** Errors in the body of a 200 that refuse the request as a whole, before S3 deletes anything. */
  private static final Set<String> REFUSALS = Set.of("MalformedXML", "InvalidRequest", "InvalidArgument",
      "MissingContentMD5", "InvalidDigest", "BadDigest");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /** Whether the bucket keeps versions, as {@code prepare} found it. */
  enum Versioning { ENABLED, SUSPENDED, UNVERSIONED, UNKNOWN }

  /**
   * What {@code prepare} found before the approval.
   *
   * @param checked  how many keys it looked at
   * @param existing how many of them hold an object now
   * @param bytes    their total size
   */
  record Look(int checked, int existing, long bytes, Versioning versioning) {}

  /**
   * The delete a call asks for, checked: a bucket on the connection's list, keys as {@code s3_delete_object} takes
   * them, a body within {@code maxRequestBytes} (the endpoint's request size; {@code 0}: unknown, not checked here).
   */
  static BatchDelete of(JsonNode a, S3Settings s, long maxRequestBytes) throws Refusal {
    String bucket = Args.bucket(a, "bucket", s);
    List<String> keys = Args.keys(a, "keys", MAX_KEYS);
    StringBuilder xml = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Delete xmlns=\"")
        .append(Change.XMLNS).append("\">\n");
    keys.forEach(k -> xml.append("  <Object><Key>").append(S3Xml.escape(k)).append("</Key></Object>\n"));
    xml.append("</Delete>\n");
    byte[] body = xml.toString().getBytes(StandardCharsets.UTF_8);
    if (maxRequestBytes > 0 && body.length > maxRequestBytes) {
      throw new Refusal("too-large", "The request lists keys of " + String.format(Locale.US, "%,d", body.length)
          + " bytes; a request may have " + String.format(Locale.US, "%,d", maxRequestBytes) + " on this endpoint.",
          "Delete fewer objects per call.");
    }
    S3Request r = S3Request.of("DeleteObjects", "POST", bucket, null).param("delete", "")
        .header("content-md5", S3Request.md5(body)).header("content-type", "application/xml").withBody(body);
    return new BatchDelete(r, bucket, keys);
  }

  /** What Activity and the approval list say the change does. */
  String reason() {
    return deletes(keys.size()) + " of " + Names.shown(bucket);
  }

  ObjectNode facts() {
    return F.objectNode().put("operation", "delete").put("bucket", bucket).put("keys", keys.size());
  }

  /** The canonical request a person approves and {@code execute} compares, as {@link Change#payload} builds it. */
  ObjectNode payload(URI uri) {
    ObjectNode p = F.objectNode();
    p.put("tool", S3Tools.DELETE_OBJECTS);
    p.put("method", request.method());
    p.put("url", uri.toString());
    ObjectNode h = p.putObject("headers");
    request.headers().forEach(h::put);
    p.put("bodySha256", request.bodySha256());
    p.put("bodyBytes", request.body().length);
    return p;
  }

  /**
   * The approver's view: the request as it goes out with the keys in its body, which objects the session may delete,
   * and, if {@code prepare} looked, how many of the keys hold an object and whether the bucket keeps versions.
   *
   * @param owner the expected bucket owner when it is known without I/O, or {@code null}
   * @param look  what {@code prepare} found, or {@code null}
   */
  ActionPreview preview(ConnectionConfig cfg, S3Settings s, URI uri, String owner, Look look) {
    String text = Change.httpText(request, uri, owner, false, s, new String(request.body(), StandardCharsets.UTF_8));
    List<Field> fields = new ArrayList<>();
    fields.add(new Field("Bucket", bucket));
    fields.add(new Field("Objects", count(keys.size()) + ": " + listed()));
    SessionPolicies.Batch session = SessionPolicies.deleteMany(s, bucket, keys);
    if (session.limitedTo() != null) {
      fields.add(new Field("Session limited to", "s3:DeleteObject on " + session.limitedTo()));
    }
    fields.add(new Field("Identity", s.identity()));
    List<Field> impact = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    warnings.add(deletes(keys.size()) + " of " + bucket + ".");
    if (look != null) {
      String exist = look.checked() == 0 ? "Not known: GateRook couldn't look at the keys"
          : (look.checked() == keys.size() ? "" : "Of the " + look.checked() + " keys looked at, ") + look.existing()
              + (look.existing() == 1 ? " holds an object" : " hold objects") + " now, "
              + String.format(Locale.US, "%,d", look.bytes()) + " bytes in all"
              + (look.checked() == keys.size() ? "" : "; " + (keys.size() - look.checked()) + " weren't looked at "
              + "in time");
      impact.add(new Field("Objects now", exist));
      switch (look.versioning()) {
        case ENABLED -> impact.add(new Field("Versioning", "On: each object gets a delete marker and its versions "
            + "stay"));
        case SUSPENDED -> {
          impact.add(new Field("Versioning", "Suspended: each object gets a delete marker; a version with the null "
              + "version id is deleted permanently, other versions stay"));
          warnings.add("Versioning is suspended on " + bucket + ": an object's null version is deleted permanently.");
        }
        case UNVERSIONED -> {
          impact.add(new Field("Versioning", "Off: the objects are deleted permanently"));
          warnings.add(bucket + " keeps no versions: the objects are deleted permanently.");
        }
        default -> {
          impact.add(new Field("Versioning", "Not known: GateRook couldn't read it"));
          warnings.add("Whether " + bucket + " keeps versions isn't known: without versioning the objects are "
              + "deleted permanently.");
        }
      }
    }
    impact.add(new Field("Answer", "S3 reports for each key whether it was deleted or failed"));
    impact.add(new Field("Retried", "No: a request whose answer is lost is reported as unknown"));
    if (s.aws() && !s.generatedPolicy()) {
      warnings.add("AWS doesn't limit this change to these objects: the credentials' own permissions apply.");
    } else if (!s.aws()) {
      impact.add(new Field("Limited by", "The access key's own permissions on " + s.target()));
    }
    Map<String, String> facets = new LinkedHashMap<>();
    facets.put("operation", "delete");
    facets.put("bucket", bucket);
    facets.put("keys", String.valueOf(keys.size()));
    String summary = S3Tools.DELETE_OBJECTS + " on " + cfg.name() + ": POST " + bucket + "?delete, "
        + count(keys.size());
    return ActionPreview.of(ActionPreview.Kind.HTTP, "http", text, cfg.name() + " · " + s.target() + " · " + bucket,
            summary.length() <= 120 ? summary : summary.substring(0, 119) + "…")
        .withFields(fields)
        .withImpact(impact)
        .withWarnings(warnings)
        .withFacets(facets)
        .withPayload(payload(uri));
  }

  /** The first keys, for a field: the body has all of them. */
  private String listed() {
    List<String> first = new ArrayList<>();
    for (String k : keys.subList(0, Math.min(5, keys.size()))) {
      first.add(Names.shown(k));
    }
    return String.join(", ", first) + (keys.size() > 5 ? ", … (" + (keys.size() - 5) + " more in the body)" : "");
  }

  /**
   * S3's answer as the agent's result: what was deleted, what failed and why, and the keys S3 didn't mention. An
   * answer that isn't a {@code DeleteResult} leaves what was deleted unknown.
   */
  ObjectNode result(S3Api.Answer a, S3Api.Call c) throws ConnectorException {
    String check = " List the keys with s3_list_objects before retrying.";
    if (a.truncated()) {
      throw ConnectorException.outcomeUnknown("S3 accepted the DeleteObjects, but its answer is larger than "
          + (MAX_ANSWER >> 20) + " MiB, so which objects were deleted is not known." + check, null);
    }
    Element root;
    try {
      root = S3Xml.parse(a.body());
    } catch (IOException e) {
      throw ConnectorException.outcomeUnknown("The answer to the DeleteObjects isn't S3's XML, so which objects were "
          + "deleted is not known." + check, e);
    }
    if (S3Xml.name(root).equals("Error")) {
      // S3 may fail the request after its 200 status, when it may have deleted some keys: the error is then the body.
      // Only a refusal of the request itself says that nothing was deleted.
      S3Api.S3Error e = S3Api.parseError(a);
      if (REFUSALS.contains(e.code())) {
        throw S3Api.error(new S3Api.Answer(400, a.headers(), a.body(), false), request, c, true);
      }
      throw ConnectorException.outcomeUnknown(c.settings().target() + " failed the DeleteObjects after accepting it ("
          + (e.code().isBlank() ? "no error code" : e.code()) + "), so which objects were deleted is not known."
          + check, null);
    }
    if (!S3Xml.name(root).equals("DeleteResult")) {
      throw ConnectorException.outcomeUnknown("The answer to the DeleteObjects isn't a DeleteResult, so which objects "
          + "were deleted is not known." + check, null);
    }
    ObjectNode out = F.objectNode().put("operation", "delete").put("bucket", bucket);
    ArrayNode deleted = out.putArray("deleted");
    ArrayNode errors = out.putArray("errors");
    Set<String> reported = new HashSet<>();
    for (Element e : S3Xml.elements(root)) {
      String key = S3Xml.text(e, "Key");
      if (key == null) {
        continue;
      }
      if (S3Xml.name(e).equals("Deleted")) {
        ObjectNode n = deleted.addObject().put("key", OutputSanitizer.sanitize(key));
        put(n, "versionId", S3Xml.text(e, "VersionId"));
        if ("true".equalsIgnoreCase(String.valueOf(S3Xml.text(e, "DeleteMarker")).strip())) {
          n.put("deleteMarker", true);
        }
        put(n, "deleteMarkerVersionId", S3Xml.text(e, "DeleteMarkerVersionId"));
        reported.add(key);
      } else if (S3Xml.name(e).equals("Error")) {
        ObjectNode n = errors.addObject().put("key", OutputSanitizer.sanitize(key));
        put(n, "code", S3Xml.text(e, "Code"));
        put(n, "message", S3Api.firstLine(S3Xml.text(e, "Message")));
        reported.add(key);
      }
    }
    List<String> missing = new ArrayList<>();
    for (String k : keys) {
      if (!reported.contains(k)) {
        missing.add(k);
      }
    }
    if (!missing.isEmpty()) {
      ArrayNode n = out.putArray("unreported");
      missing.forEach(k -> n.add(OutputSanitizer.sanitize(k)));
    }
    out.put("deletedCount", deleted.size()).put("errorCount", errors.size()).put("changed", !deleted.isEmpty());
    return out;
  }

  /** The text of the result: counts, then each failure. */
  String text(ObjectNode out) {
    int deleted = out.path("deletedCount").asInt();
    int failed = out.path("errorCount").asInt();
    int markers = 0;
    for (JsonNode d : out.path("deleted")) {
      markers += d.path("deleteMarker").asBoolean(false) ? 1 : 0;
    }
    StringBuilder text = new StringBuilder(deleted == keys.size() ? "Deleted " + count(deleted)
        : "Deleted " + deleted + " of the " + count(keys.size())).append(" of ").append(bucket).append('.');
    if (markers > 0) {
      text.append(' ').append(markers).append(markers == 1 ? " got a delete marker: its versions stay."
          : " got delete markers: their versions stay.");
    }
    if (failed > 0) {
      text.append(' ').append(failed).append(" failed:");
      int shown = 0;
      for (JsonNode e : out.path("errors")) {
        if (shown++ == 20) {
          text.append("\n… and ").append(failed - 20).append(" more");
          break;
        }
        text.append('\n').append(Names.shown(e.path("key").asString())).append(": ").append(e.path("code")
            .asString("Error")).append(e.has("message") ? " (" + e.get("message").asString() + ")" : "");
      }
    }
    int unreported = out.path("unreported").size();
    if (unreported > 0) {
      text.append("\nS3 didn't report ").append(unreported).append(unreported == 1 ? " key" : " keys")
          .append(": check ").append(unreported == 1 ? "it" : "them").append(" with s3_head_object.");
    }
    return text.toString();
  }

  private static void put(ObjectNode n, String field, String value) {
    if (value != null && !value.isBlank()) {
      n.put(field, OutputSanitizer.sanitize(value.strip()));
    }
  }

  /** Before the approval only the keys are certain: an object may or may not exist at each of them. */
  private static String deletes(int n) {
    return n == 1 ? "Deletes the object at 1 key" : "Deletes the objects at " + n + " keys";
  }

  private static String count(int n) {
    return n + (n == 1 ? " object" : " objects");
  }
}
