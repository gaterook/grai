package com.gaterook.connectors.s3;

import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.support.OutputSanitizer;
import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.w3c.dom.Element;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code s3_get_bucket}: the settings that decide what a bucket does with its objects (its region, versioning, default
 * encryption, lifecycle and CORS rules, object lock and public access block), each from one {@code GET} of the
 * bucket's subresource under a session policy of exactly those actions on the one bucket. A setting the provider
 * doesn't implement, the credentials may not read or the bucket doesn't have is reported in its section, and the other
 * sections are still read. The bucket policy, ACLs, notifications, replication, inventory, logging and website
 * configuration are never read.
 */
final class BucketSettings {

  /** A section as its answer reports it: {@code state}. */
  static final String READ = "read";
  static final String ABSENT = "absent";
  static final String NOT_READABLE = "not readable";
  static final String NOT_SUPPORTED = "not supported";

  /** Most of a configuration's XML read: 1,000 lifecycle rules, S3's limit, fit. */
  static final long MAX_ANSWER = 1024 * 1024;

  /** Refusals of the credentials themselves: no section would be read, so the call fails. */
  private static final Set<String> CREDENTIALS = Set.of("InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken",
      "InvalidToken", "TokenRefreshRequired", "InvalidSecurity", "RequestTimeTooSkewed");
  /** How S3-compatible services say they don't have a setting at all. */
  private static final Set<String> UNSUPPORTED = Set.of("NotImplemented", "MethodNotAllowed", "UnsupportedOperation",
      "NotSupported");
  /** A service that doesn't know the subresource may call it a bad argument or an invalid request. */
  private static final Set<String> UNKNOWN_SUBRESOURCE = Set.of("InvalidArgument", "InvalidRequest");

  /** S3's elements that repeat, as arrays under these names. */
  private static final Map<String, String> LISTS = Map.ofEntries(Map.entry("Rule", "rules"),
      Map.entry("CORSRule", "rules"), Map.entry("Transition", "transitions"),
      Map.entry("NoncurrentVersionTransition", "noncurrentVersionTransitions"), Map.entry("Tag", "tags"),
      Map.entry("AllowedHeader", "allowedHeaders"), Map.entry("AllowedMethod", "allowedMethods"),
      Map.entry("AllowedOrigin", "allowedOrigins"), Map.entry("ExposeHeader", "exposeHeaders"),
      Map.entry("EncryptionType", "encryptionTypes"));
  /** Elements that hold others: objects even when S3 sends them empty (an empty {@code Filter} is every object). */
  private static final Set<String> OBJECTS = Set.of("Rule", "CORSRule", "Filter", "And", "Tag", "Expiration",
      "Transition", "NoncurrentVersionExpiration", "NoncurrentVersionTransition", "AbortIncompleteMultipartUpload",
      "ApplyServerSideEncryptionByDefault", "BlockedEncryptionTypes", "DefaultRetention");
  private static final Set<String> NUMBERS = Set.of("Days", "NoncurrentDays", "NewerNoncurrentVersions",
      "DaysAfterInitiation", "ObjectSizeGreaterThan", "ObjectSizeLessThan", "MaxAgeSeconds", "Years");
  private static final Set<String> FLAGS = Set.of("ExpiredObjectDeleteMarker", "BucketKeyEnabled", "BlockPublicAcls",
      "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets");
  /** Elements that hold text: their text even if a server nests elements in them, as the output schema says. */
  private static final Set<String> TEXTS = Set.of("ID", "SSEAlgorithm", "KMSMasterKeyID", "AllowedOrigin",
      "AllowedMethod", "AllowedHeader", "ExposeHeader", "Status", "Prefix", "Key", "Value", "Date", "StorageClass",
      "Mode", "EncryptionType");
  private static final Map<String, String> FIELDS = Map.of("ID", "id", "SSEAlgorithm", "sseAlgorithm",
      "KMSMasterKeyID", "kmsMasterKeyId");
  /** Element names that become JSON fields; anything else a server sends is left out. */
  private static final Pattern ELEMENT = Pattern.compile("^[A-Za-z][A-Za-z0-9]{0,63}$");
  /** S3's configurations nest four levels; a deeper answer is cut there. */
  private static final int MAX_DEPTH = 8;
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /**
   * One setting: the name {@code sections} takes, the subresource that reads it, S3's operation, the root element of
   * its answer, the IAM action it needs and what it means when the bucket has none.
   */
  enum Section {
    LOCATION("location", "location", "GetBucketLocation", "LocationConstraint", "s3:GetBucketLocation", null),
    VERSIONING("versioning", "versioning", "GetBucketVersioning", "VersioningConfiguration", "s3:GetBucketVersioning",
        null),
    ENCRYPTION("encryption", "encryption", "GetBucketEncryption", "ServerSideEncryptionConfiguration",
        "s3:GetEncryptionConfiguration", "The bucket has no default encryption."),
    LIFECYCLE("lifecycle", "lifecycle", "GetBucketLifecycleConfiguration", "LifecycleConfiguration",
        "s3:GetLifecycleConfiguration", "The bucket has no lifecycle rules."),
    CORS("cors", "cors", "GetBucketCors", "CORSConfiguration", "s3:GetBucketCORS", "The bucket has no CORS rules."),
    OBJECT_LOCK("objectLock", "object-lock", "GetObjectLockConfiguration", "ObjectLockConfiguration",
        "s3:GetBucketObjectLockConfiguration", "Object lock isn't enabled on the bucket."),
    PUBLIC_ACCESS_BLOCK("publicAccessBlock", "publicAccessBlock", "GetPublicAccessBlock",
        "PublicAccessBlockConfiguration", "s3:GetBucketPublicAccessBlock", "The bucket has no public access block "
        + "of its own; the account's settings still apply.");

    final String id;
    final String subresource;
    final String operation;
    final String root;
    final String action;
    final String absent;

    Section(String id, String subresource, String operation, String root, String action, String absent) {
      this.id = id;
      this.subresource = subresource;
      this.operation = operation;
      this.root = root;
      this.action = action;
      this.absent = absent;
    }

    /** The section {@code sections} names {@code id}, or {@code null}. */
    static Section of(String id) {
      for (Section s : values()) {
        if (s.id.equals(id)) {
          return s;
        }
      }
      return null;
    }

    /** {@code GET /?<subresource>} of {@code bucket}. */
    S3Request request(String bucket) {
      return S3Request.of(operation, "GET", bucket, null).param(subresource, "");
    }
  }

  private final S3Api api;

  BucketSettings(S3Api api) {
    this.api = api;
  }

  /** The sections a call asks for, in their own order; all of them when it names none. */
  static List<Section> sections(JsonNode a) throws Refusal {
    JsonNode n = a.get("sections");
    if (n == null || n.isNull()) {
      return List.of(Section.values());
    }
    if (!n.isArray() || n.isEmpty()) {
      throw Refusal.badArgument("sections lists the settings to read, such as [\"versioning\", \"cors\"]; leave it out "
          + "to read all of them");
    }
    EnumSet<Section> out = EnumSet.noneOf(Section.class);
    for (JsonNode v : n) {
      Section s = v.isString() ? Section.of(v.asString()) : null;
      if (s == null) {
        throw Refusal.badArgument("sections takes " + names() + (v.isString() ? "; " + Names.brief(v.asString())
            + " isn't one" : ""));
      }
      out.add(s);
    }
    return List.copyOf(out);
  }

  private static String names() {
    List<String> ids = new ArrayList<>();
    for (Section s : Section.values()) {
      ids.add(s.id);
    }
    return String.join(", ", ids);
  }

  ToolResult read(S3Api.Call c, JsonNode args) throws ConnectorException, Refusal {
    S3Settings s = c.settings();
    ExecContext ctx = c.ctx();
    String bucket = Args.bucket(args, "bucket", s);
    List<Section> sections = sections(args);
    String policy = SessionPolicies.bucketSettings(s, bucket, sections);
    ObjectNode out = F.objectNode().put("bucket", bucket);
    int unreadable = 0;
    for (Section section : sections) {
      ObjectNode n = section(c, bucket, section, policy);
      out.set(section.id, n);
      if (NOT_READABLE.equals(n.path("state").asString())) {
        unreadable++;
      }
    }
    // Room is left for the notes below.
    boolean cut = fit(out, Reads.budget(ctx) - 512);
    List<String> notes = new ArrayList<>();
    if (unreadable == sections.size()) {
      notes.add("The credentials may read none of these settings." + (s.aws() && !s.listed() ? " Without a bucket "
          + "list, GateRook uses only buckets of the credentials' own account." : ""));
    }
    if (cut) {
      notes.add("Rules were left out to fit the endpoint's response size: ask for one section at a time.");
    }
    if (!notes.isEmpty()) {
      ArrayNode n = out.putArray("notes");
      notes.forEach(n::add);
    }
    StringBuilder text = new StringBuilder(bucket).append(" · ").append(s.target());
    for (Section section : sections) {
      text.append('\n').append(section.id).append(": ").append(summary(section, (ObjectNode) out.get(section.id)));
    }
    notes.forEach(note -> text.append('\n').append(note));
    ToolResult result = ToolResult.json(out, text.toString());
    return cut ? result.truncated("size_limit") : result;
  }

  /**
   * One section: S3's configuration, or its state when there is none to read. A missing bucket, another region, a
   * refusal of the credentials themselves and a server failure fail the call: no other section would do better.
   */
  ObjectNode section(S3Api.Call c, String bucket, Section section, String policy) throws ConnectorException {
    S3Request r = section.request(bucket);
    S3Api.Answer a = api.send(c, r, policy, MAX_ANSWER);
    if (a.status() == 200) {
      return parse(c.settings(), section, a, r);
    }
    S3Api.S3Error e = S3Api.parseError(a);
    String code = e.code();
    String said = e.message().isBlank() ? (code.isBlank() ? "HTTP " + a.status() : code) : e.message();
    if (a.status() == 404 && !code.equals("NoSuchBucket")) {
      return state(ABSENT, section.absent != null ? section.absent : "S3 answered " + section.operation + " with 404 ("
          + said + ").");
    }
    if (a.status() == 403 && !CREDENTIALS.contains(code)) {
      return state(NOT_READABLE, "The credentials may not read it: " + said + ".");
    }
    if (a.status() == 405 || a.status() == 501 || UNSUPPORTED.contains(code)
        || a.status() == 400 && UNKNOWN_SUBRESOURCE.contains(code)) {
      return state(NOT_SUPPORTED, c.settings().target() + " doesn't implement " + section.operation + ": " + said
          + ".");
    }
    throw S3Api.error(a, r, c, false);
  }

  /**
   * The versioning status of {@code bucket} ({@code Enabled}, {@code Suspended} or {@code Unversioned}), or
   * {@code null} when the provider doesn't implement it or the credentials may not read it.
   */
  String versioning(S3Api.Call c, String bucket) {
    try {
      ObjectNode n = section(c, bucket, Section.VERSIONING, SessionPolicies.bucketSettings(c.settings(), bucket,
          List.of(Section.VERSIONING)));
      return READ.equals(n.path("state").asString()) ? n.path("status").asString(null) : null;
    } catch (ConnectorException e) {
      return null;
    }
  }

  private static ObjectNode parse(S3Settings s, Section section, S3Api.Answer a, S3Request r)
      throws ConnectorException {
    if (a.truncated()) {
      throw ConnectorException.resourceError("The answer to " + r.operation() + " is larger than "
          + (MAX_ANSWER >> 20) + " MiB.", null);
    }
    Element root;
    try {
      root = S3Xml.parse(a.body());
    } catch (IOException e) {
      return state(NOT_SUPPORTED, s.target() + " answered " + r.operation() + " with something other than S3's XML.");
    }
    // Servers that write answers from AWS's API models may name the root after the operation (moto 5.2.4 does).
    if (!S3Xml.name(root).equals(section.root) && !S3Xml.name(root).equals(section.operation + "Response")) {
      return state(NOT_SUPPORTED, s.target() + " answered " + r.operation() + " with " + Names.brief(S3Xml.name(root))
          + " instead of S3's " + section.root + ".");
    }
    ObjectNode n = state(READ, null);
    switch (section) {
      case LOCATION -> {
        String constraint = root.getTextContent() == null ? "" : root.getTextContent().strip();
        // Amazon S3 names us-east-1 by no constraint and eu-west-1, in the oldest buckets, by EU.
        String region = !s.aws() ? constraint : constraint.isEmpty() ? "us-east-1"
            : constraint.equals("EU") ? "eu-west-1" : constraint;
        if (region.isEmpty()) {
          n.put("message", s.target() + " names no region for the bucket.");
        } else {
          n.put("region", OutputSanitizer.sanitize(region));
        }
      }
      case VERSIONING -> {
        String status = S3Xml.text(root, "Status");
        n.put("status", status == null || status.isBlank() ? "Unversioned" : OutputSanitizer.sanitize(status.strip()));
        String mfa = S3Xml.text(root, "MfaDelete");
        if (mfa != null && !mfa.isBlank()) {
          n.put("mfaDelete", OutputSanitizer.sanitize(mfa.strip()));
        }
      }
      case OBJECT_LOCK -> {
        String enabled = S3Xml.text(root, "ObjectLockEnabled");
        if (enabled != null && !enabled.isBlank()) {
          n.put("objectLockEnabled", OutputSanitizer.sanitize(enabled.strip()));
        }
        Element rule = S3Xml.child(root, "Rule");
        Element retention = rule == null ? null : S3Xml.child(rule, "DefaultRetention");
        if (retention != null) {
          n.set("defaultRetention", tree(retention, 1));
        }
      }
      case PUBLIC_ACCESS_BLOCK -> {
        for (String flag : List.of("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
            "RestrictPublicBuckets")) {
          JsonNode v = S3Xml.child(root, flag) == null ? null : scalar(flag, S3Xml.text(root, flag));
          if (v != null) {
            n.set(field(flag), v);
          }
        }
      }
      default -> {
        // Encryption, lifecycle and CORS: lists of rules, every element S3 sends.
        n.setAll(tree(root, 1));
        if (!(n.get("rules") instanceof ArrayNode)) {
          n.putArray("rules");
        }
        String minimum = a.header("x-amz-transition-default-minimum-object-size");
        if (section == Section.LIFECYCLE && minimum != null && !minimum.isBlank()) {
          n.put("transitionDefaultMinimumObjectSize", OutputSanitizer.sanitize(minimum.strip()));
        }
      }
    }
    return n;
  }

  /** The child elements of {@code e} as JSON: S3's names in lower camel case, repeated elements as arrays. */
  static ObjectNode tree(Element e, int depth) {
    ObjectNode out = F.objectNode();
    for (Element c : S3Xml.elements(e)) {
      String name = S3Xml.name(c);
      if (!ELEMENT.matcher(name).matches()) {
        continue;
      }
      boolean scalar = TEXTS.contains(name) || NUMBERS.contains(name) || FLAGS.contains(name);
      JsonNode value;
      if (!scalar && (OBJECTS.contains(name) || !S3Xml.elements(c).isEmpty())) {
        value = depth < MAX_DEPTH ? tree(c, depth + 1) : F.objectNode();
      } else {
        value = scalar(name, c.getTextContent() == null ? "" : c.getTextContent());
      }
      if (value == null) {
        continue;
      }
      String list = LISTS.get(name);
      if (list != null) {
        JsonNode known = out.get(list);
        (known instanceof ArrayNode array ? array : out.putArray(list)).add(value);
      } else if (!(out.get(field(name)) instanceof ArrayNode)) {
        out.set(field(name), value);
      }
    }
    return out;
  }

  /** A number, a flag or text; {@code null} for a flag that is neither true nor false. */
  private static JsonNode scalar(String name, String text) {
    String t = text.strip();
    if (NUMBERS.contains(name)) {
      try {
        return F.numberNode(Long.parseLong(t));
      } catch (NumberFormatException notANumber) {
        // As S3 wrote it.
      }
    }
    if (FLAGS.contains(name)) {
      return t.equalsIgnoreCase("true") || t.equalsIgnoreCase("false") ? F.booleanNode(t.equalsIgnoreCase("true"))
          : null;
    }
    return F.stringNode(OutputSanitizer.sanitize(text));
  }

  /** {@code NoncurrentVersionExpiration} as {@code noncurrentVersionExpiration}, {@code ID} as {@code id}. */
  static String field(String element) {
    String known = FIELDS.get(element);
    if (known != null) {
      return known;
    }
    int upper = 0;
    while (upper < element.length() && Character.isUpperCase(element.charAt(upper))) {
      upper++;
    }
    if (upper == 0) {
      return element;
    }
    if (upper == element.length()) {
      return element.toLowerCase(Locale.ROOT);
    }
    int lower = upper == 1 ? 1 : upper - 1;
    return element.substring(0, lower).toLowerCase(Locale.ROOT) + element.substring(lower);
  }

  private static ObjectNode state(String state, String message) {
    ObjectNode n = F.objectNode().put("state", state);
    if (message != null) {
      n.put("message", message);
    }
    return n;
  }

  /**
   * Cuts rules, lifecycle's first, until {@code out} fits {@code budget} characters; each cut section keeps its
   * {@code ruleCount}. Whether anything was cut.
   */
  private static boolean fit(ObjectNode out, long budget) {
    // Each rule is measured once: a lifecycle configuration may have 1,000 of them.
    long size = out.toString().length();
    boolean cut = false;
    for (Section section : List.of(Section.LIFECYCLE, Section.CORS, Section.ENCRYPTION)) {
      JsonNode n = out.get(section.id);
      if (size <= budget) {
        break;
      }
      if (n == null || !(n.get("rules") instanceof ArrayNode rules) || rules.isEmpty()) {
        continue;
      }
      int all = rules.size();
      while (!rules.isEmpty() && size > budget) {
        size -= rules.get(rules.size() - 1).toString().length() + 1;
        rules.remove(rules.size() - 1);
      }
      ((ObjectNode) n).put("ruleCount", all).put("truncated", true);
      size += 40;
      cut = true;
    }
    return cut;
  }

  /** One line of the answer's text: {@code versioning: Enabled}. */
  private static String summary(Section section, ObjectNode n) {
    String state = n.path("state").asString("");
    if (!READ.equals(state)) {
      return state + (n.has("message") ? ": " + n.get("message").asString() : "");
    }
    return switch (section) {
      case LOCATION -> n.has("region") ? n.get("region").asString() : n.path("message").asString("");
      case VERSIONING -> n.path("status").asString("") + (n.has("mfaDelete") ? ", MFA delete "
          + n.get("mfaDelete").asString() : "");
      case ENCRYPTION -> {
        List<String> algorithms = new ArrayList<>();
        for (JsonNode rule : n.path("rules")) {
          JsonNode d = rule.path("applyServerSideEncryptionByDefault");
          String algorithm = d.path("sseAlgorithm").asString("");
          if (!algorithm.isEmpty()) {
            algorithms.add(algorithm + (d.has("kmsMasterKeyId") ? " with key " + d.get("kmsMasterKeyId").asString()
                : "") + (rule.path("bucketKeyEnabled").asBoolean(false) ? ", bucket key on" : ""));
          }
        }
        yield algorithms.isEmpty() ? rules(n) : String.join("; ", algorithms);
      }
      case OBJECT_LOCK -> {
        StringBuilder t = new StringBuilder(n.path("objectLockEnabled").asString("Not enabled"));
        JsonNode r = n.path("defaultRetention");
        if (r.isObject()) {
          t.append(", default retention ").append(r.path("mode").asString("")).append(' ')
              .append(r.has("days") ? r.get("days").asString() + " days" : r.path("years").asString("") + " years");
        }
        yield t.toString();
      }
      case PUBLIC_ACCESS_BLOCK -> {
        List<String> on = new ArrayList<>();
        n.properties().forEach(p -> {
          if (p.getValue().isBoolean() && p.getValue().asBoolean()) {
            on.add(p.getKey());
          }
        });
        yield on.size() == 4 ? "all four blocks on" : on.isEmpty() ? "no block on" : String.join(", ", on) + " on";
      }
      default -> rules(n);
    };
  }

  private static String rules(ObjectNode n) {
    int shown = n.path("rules").size();
    int all = n.path("ruleCount").asInt(shown);
    return all + (all == 1 ? " rule" : " rules") + (all > shown ? " (" + shown + " shown)" : "");
  }
}
