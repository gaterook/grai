package com.gaterook.connectors.s3;

import com.gaterook.connector.api.ActionPreview;
import com.gaterook.connector.api.ActionPreview.Field;
import com.gaterook.connector.api.Classification;
import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Connector;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.ConnectorManifest;
import com.gaterook.connector.api.Env;
import com.gaterook.connector.api.ExecContext;
import com.gaterook.connector.api.HealthResult;
import com.gaterook.connector.api.PolicyView;
import com.gaterook.connector.api.PreparedAction;
import com.gaterook.connector.api.SecretResolver;
import com.gaterook.connector.api.Suggestions;
import com.gaterook.connector.api.TestResult;
import com.gaterook.connector.api.TestResult.Hint;
import com.gaterook.connector.api.TestResult.Severity;
import com.gaterook.connector.api.ToolCall;
import com.gaterook.connector.api.ToolResult;
import com.gaterook.connectors.cloudauth.CloudCredentials;
import com.gaterook.connectors.cloudauth.CloudLocal;
import com.gaterook.connectors.support.BuiltIn;
import com.gaterook.connectors.support.SchemaResources;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.w3c.dom.Element;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * S3-compatible object storage (docs/s3.md): {@code s3_list_buckets}, {@code s3_get_bucket}, {@code s3_list_objects},
 * {@code s3_list_object_versions}, {@code s3_head_object}, {@code s3_get_object_tags} and {@code s3_read_object} read;
 * {@code s3_put_object}, {@code s3_put_object_tags}, {@code s3_copy_object}, {@code s3_delete_object} and
 * {@code s3_delete_objects} run one request a person approved.
 *
 * <p>The route of a call comes from {@link #classify} without I/O: buckets on the connection's list, keys, metadata
 * and tags the connector can send as they are ({@link Names}), a body within the endpoint's request size. A read
 * sends only {@code GET} and {@code HEAD}; a change is built from its arguments and the connection alone
 * ({@link Change}, {@link BatchDelete}), shown exactly as it will be sent, and built again and compared with the
 * approved payload before {@code execute} sends it. On Amazon S3 with an IAM role, AWS enforces the same: each call
 * assumes the role under a session policy for its tool on the listed buckets or the one bucket it reads, or for a
 * change its action on the objects it changes ({@link SessionPolicies}). No presigned URL is ever made.
 */
public final class S3Connector implements Connector {

  static final String TYPE = "s3";
  private static final JsonNodeFactory F = JsonNodeFactory.instance;

  /** Up to this many keys of {@code s3_delete_objects}, {@code prepare} looks at each one; more, it lists them. */
  static final int FEW_KEYS = 5;
  /** Keys of {@code s3_delete_objects} that {@code prepare} looks at one by one: few, or what a listing left. */
  static final int MAX_HEADS = 20;
  /** Pages of one listing {@code prepare} reads to find many keys at once. */
  static final int MAX_LOOK_PAGES = 3;
  /** {@code prepare} stops looking when less than this is left of its budget. */
  static final Duration LOOK_RESERVE = Duration.ofMillis(1500);

  private final CloudCredentials cloud;
  private final S3Api api;
  private final Reads reads;
  private final BucketSettings buckets;
  private final ConnectorManifest manifest;
  /** What the setup helpers read of this computer: AWS profiles and regions. */
  private final CloudLocal local;

  public S3Connector(CloudCredentials cloud) {
    this(cloud, cloud == null ? null : new CloudLocal(cloud.endpoints()));
  }

  /** {@code local}: the profiles and regions the setup helpers read (tests: their own files and environment). */
  S3Connector(CloudCredentials cloud, CloudLocal local) {
    this.cloud = Objects.requireNonNull(cloud, "cloud");
    this.local = Objects.requireNonNull(local, "local");
    this.api = new S3Api(cloud);
    this.reads = new Reads(api);
    this.buckets = new BucketSettings(api);
    SchemaResources schemas = SchemaResources.of(S3Connector.class, TYPE);
    this.manifest = ConnectorManifest.builder(TYPE, BuiltIn.VERSION, ConnectorManifest.Kind.BUILT_IN)
        .name("S3 object storage")
        .icon("archive")
        .group("Cloud")
        .description("Buckets and their settings, objects, versions, tags and text reads on Amazon S3 and "
            + "S3-compatible storage. Writes, tag changes and deletes wait for approval.")
        .configSchema(schemas.load("config"))
        .tools(S3Tools.definitions(schemas))
        .access(new ConnectorManifest.RequiredAccess(List.of("s3.*.amazonaws.com", "*.s3.*.amazonaws.com",
            "sts.*.amazonaws.com"), List.of(), List.of("~/.aws/config", "~/.aws/credentials")))
        .build();
  }

  @Override
  public ConnectorManifest manifest() {
    return manifest;
  }

  // ── Classification ──────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public Classification classify(ToolCall call, ConnectionConfig cfg, PolicyView policy) {
    S3Settings s;
    try {
      s = S3Settings.of(cfg);
    } catch (ConnectorException e) {
      return Classification.deny(policy.rule("bad-config"), e.getMessage(), "Complete the connection's settings.");
    }
    JsonNode a = call.arguments();
    try {
      switch (call.tool()) {
        case S3Tools.LIST_BUCKETS -> {
          Reads.bucketPrefix(a);
          return Classification.read();
        }
        case S3Tools.GET_BUCKET -> {
          Args.bucket(a, "bucket", s);
          BucketSettings.sections(a);
          return Classification.read();
        }
        case S3Tools.LIST_OBJECTS, S3Tools.LIST_OBJECT_VERSIONS -> {
          Args.bucket(a, "bucket", s);
          for (String field : List.of("prefix", "delimiter", "startAfter")) {
            String problem = Names.listTextProblem(Args.text(a, field), field);
            if (problem != null) {
              throw Refusal.badArgument(problem);
            }
          }
          return Classification.read();
        }
        case S3Tools.HEAD_OBJECT, S3Tools.GET_OBJECT_TAGS -> {
          Args.bucket(a, "bucket", s);
          Args.key(a, "key", false);
          Args.version(a, "versionId");
          return Classification.read();
        }
        case S3Tools.READ_OBJECT -> {
          Args.bucket(a, "bucket", s);
          Reads.readableKey(a);
          Reads.binaryFormat(a);
          Args.version(a, "versionId");
          return Classification.read();
        }
        case S3Tools.PUT_OBJECT, S3Tools.PUT_OBJECT_TAGS, S3Tools.COPY_OBJECT, S3Tools.DELETE_OBJECT -> {
          Change ch = Change.of(call.tool(), a, s, policy.limits() == null ? 0 : policy.limits().maxRequestBytes());
          var facts = ch.facts();
          if (S3Tools.PUT_OBJECT.equals(call.tool()) && a.has("base64")) facts.put("requiresHumanApproval", true);
          return Classification.mutation(ch.reason(), facts);
        }
        case S3Tools.DELETE_OBJECTS -> {
          BatchDelete b = BatchDelete.of(a, s, policy.limits() == null ? 0 : policy.limits().maxRequestBytes());
          return Classification.mutation(b.reason(), b.facts());
        }
        default -> {
          return Classification.deny(policy.rule("unknown-tool"), manifest.name() + " has no tool " + call.tool()
              + ".", null);
        }
      }
    } catch (Refusal r) {
      return Classification.deny(policy.rule(r.rule), r.getMessage(), r.hint);
    }
  }

  // ── The exact action ────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ActionPreview describeAction(ToolCall call, ConnectionConfig cfg) {
    S3Settings s;
    try {
      s = S3Settings.of(cfg);
    } catch (ConnectorException e) {
      return notRunnable(call, cfg, e.getMessage());
    }
    if (S3Tools.CHANGES.contains(call.tool())) {
      try {
        if (call.tool().equals(S3Tools.DELETE_OBJECTS)) {
          BatchDelete b = BatchDelete.of(call.arguments(), s, 0);
          return b.preview(cfg, s, api.uri(s, b.request()), api.knownOwner(cfg, s), null);
        }
        Change ch = Change.of(call.tool(), call.arguments(), s, 0);
        return ch.preview(cfg, s, api.uri(s, ch.request()), api.knownOwner(cfg, s), null);
      } catch (Refusal r) {
        return notRunnable(call, cfg, r.getMessage());
      }
    }
    // A read tool an endpoint put in Approval: its arguments are the whole action.
    ObjectNode args = call.arguments().deepCopy();
    ObjectNode payload = F.objectNode().put("tool", call.tool());
    payload.set("arguments", args);
    String bucket = call.string("bucket");
    String reads = switch (call.tool()) {
      case S3Tools.READ_OBJECT -> "Up to maxBytes of one object, no change";
      case S3Tools.GET_BUCKET -> "The bucket's settings, no change";
      case S3Tools.GET_OBJECT_TAGS -> "The object's tags, no change";
      default -> "Names and metadata, no change";
    };
    return ActionPreview.of(ActionPreview.Kind.JSON, "json", args.toString(), cfg.name() + " · " + s.target()
            + (bucket == null ? "" : " · " + bucket), shorten(call.tool() + " on " + cfg.name(), 120))
        .withPayload(payload)
        .withFacets(Map.of("tool", call.tool()))
        .withImpact(List.of(new Field("Reads", reads)));
  }

  private static ActionPreview notRunnable(ToolCall call, ConnectionConfig cfg, String why) {
    return ActionPreview.of(ActionPreview.Kind.TEXT, "text", "Not runnable: " + why, cfg.name(),
        shorten(call.tool() + " on " + cfg.name() + ": not runnable", 120)).withPayload(F.objectNode());
  }

  /**
   * A change: the exact request of {@link #describeAction}, and what its target holds now, as far as the credentials
   * may read it: {@code HeadObject} of the object, its tags before a tag change, or for several objects which of them
   * exist and whether the bucket keeps versions. The approver sees what it creates, replaces or deletes. A call
   * {@code classify} would refuse is rejected without a request.
   */
  @Override
  public PreparedAction prepare(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    if (!S3Tools.CHANGES.contains(call.tool())) {
      return PreparedAction.approval(describeAction(call, cfg), null);
    }
    S3Settings s;
    try {
      s = S3Settings.of(cfg);
    } catch (ConnectorException e) {
      return PreparedAction.reject("The settings of " + cfg.name() + " can't be used: " + e.getMessage());
    }
    S3Api.Call c = new S3Api.Call(cfg, s, secrets, ctx);
    try {
      if (call.tool().equals(S3Tools.DELETE_OBJECTS)) {
        BatchDelete b = BatchDelete.of(call.arguments(), s, ctx.limits().maxRequestBytes());
        return PreparedAction.approval(b.preview(cfg, s, api.uri(s, b.request()), api.knownOwner(cfg, s),
            lookAll(c, b)), null);
      }
      Change ch = Change.of(call.tool(), call.arguments(), s, ctx.limits().maxRequestBytes());
      Change.Impact impact = ch.tool().equals(S3Tools.PUT_OBJECT_TAGS) ? lookTags(c, ch)
          : look(c, ch.bucket(), ch.key(), ch.versionId());
      if (ch.sourceBucket() != null) {
        Change.Impact source = look(c, ch.sourceBucket(), ch.sourceKey(), ch.sourceVersionId());
        impact = impact.withSource(source.known() ? source.exists() ? source.describe() : "Nothing: there is no "
            + "such object now" : null);
      }
      return PreparedAction.approval(ch.preview(cfg, s, api.uri(s, ch.request()), api.knownOwner(cfg, s), impact),
          null);
    } catch (Refusal r) {
      return PreparedAction.reject(r.forAgent());
    }
  }

  /** What is at {@code bucket/key} now, or {@link Change.Impact#UNKNOWN} when the look fails. */
  private Change.Impact look(S3Api.Call c, String bucket, String key, String versionId) {
    try {
      Reads.Head h = reads.head(c, bucket, key, versionId, SessionPolicies.read(c.settings(), S3Tools.HEAD_OBJECT));
      return new Change.Impact(true, true, h.size() < 0 ? null : String.format(Locale.US, "%,d bytes", h.size()),
          h.contentType(), h.lastModified(), null, null);
    } catch (ConnectorException e) {
      return missing(e) ? new Change.Impact(true, false, null, null, null, null, null) : Change.Impact.UNKNOWN;
    }
  }

  /** The tags of the object a tag change replaces, secrets' values masked; or why there are none to show. */
  private Change.Impact lookTags(S3Api.Call c, Change ch) {
    try {
      Reads.Tags t = reads.tags(c, ch.bucket(), ch.key(), ch.versionId(), SessionPolicies.objectTags(c.settings(),
          ch.bucket(), ch.versionId() != null));
      return new Change.Impact(true, true, null, null, null, null, Reads.shown(t.tags()));
    } catch (ConnectorException e) {
      return missing(e) ? new Change.Impact(true, false, null, null, null, null, null) : Change.Impact.UNKNOWN;
    }
  }

  /** Whether S3 said that the object, or the version, isn't there ({@link S3Api#error}). */
  private static boolean missing(ConnectorException e) {
    return e.kind() == ConnectorException.Kind.BAD_INPUT && (e.getMessage().startsWith("There is no object")
        || e.getMessage().startsWith("That version of"));
  }

  /**
   * Which keys of a delete hold an object now and how large they are, and whether the bucket keeps versions, within
   * the budget of {@code prepare}: up to {@value #FEW_KEYS} keys one {@code HeadObject} each; more keys the first one,
   * then up to {@value #MAX_LOOK_PAGES} pages of one listing from it under their common prefix, then
   * {@code HeadObject} of what the listing didn't reach, up to {@value #MAX_HEADS}. A look that fails or runs out of
   * time leaves keys unchecked.
   */
  private BatchDelete.Look lookAll(S3Api.Call c, BatchDelete b) {
    String status = enough(c) ? buckets.versioning(c, b.bucket()) : null;
    BatchDelete.Versioning versioning = status == null ? BatchDelete.Versioning.UNKNOWN : switch (status) {
      case "Enabled" -> BatchDelete.Versioning.ENABLED;
      case "Suspended" -> BatchDelete.Versioning.SUSPENDED;
      case "Unversioned" -> BatchDelete.Versioning.UNVERSIONED;
      default -> BatchDelete.Versioning.UNKNOWN;
    };
    // S3 lists keys in the order of their UTF-8 bytes.
    List<String> sorted = new ArrayList<>(b.keys());
    sorted.sort((x, y) -> Arrays.compareUnsigned(x.getBytes(StandardCharsets.UTF_8),
        y.getBytes(StandardCharsets.UTF_8)));
    Map<String, Long> found = new HashMap<>();
    Set<String> checked = new HashSet<>();
    List<String> heads = sorted;
    if (sorted.size() > FEW_KEYS) {
      String first = sorted.getFirst();
      head(c, b.bucket(), first, found, checked);
      byte[] last = listed(c, b.bucket(), SessionPolicies.commonPrefix(sorted), first, sorted.getLast(),
          new HashSet<>(sorted), found);
      heads = new ArrayList<>();
      for (String k : sorted.subList(1, sorted.size())) {
        if (last != null && Arrays.compareUnsigned(k.getBytes(StandardCharsets.UTF_8), last) <= 0) {
          checked.add(k);
        } else {
          heads.add(k);
        }
      }
    }
    int asked = 0;
    for (String k : heads) {
      if (checked.contains(k)) {
        continue;
      }
      if (asked++ == MAX_HEADS || !enough(c)) {
        break;
      }
      head(c, b.bucket(), k, found, checked);
    }
    long bytes = 0;
    for (long size : found.values()) {
      bytes += Math.max(0, size);
    }
    return new BatchDelete.Look(checked.size(), found.size(), bytes, versioning);
  }

  /** {@code HeadObject} of one key of a delete: its size when it exists; nothing when the look fails. */
  private void head(S3Api.Call c, String bucket, String key, Map<String, Long> found, Set<String> checked) {
    if (!enough(c)) {
      return;
    }
    try {
      Reads.Head h = reads.head(c, bucket, key, null, SessionPolicies.read(c.settings(), S3Tools.HEAD_OBJECT));
      found.put(key, h.size());
      checked.add(key);
    } catch (ConnectorException e) {
      if (missing(e)) {
        checked.add(key);
      }
    }
  }

  /**
   * One listing of {@code bucket} under {@code prefix} after {@code after}: each key of {@code wanted} it shows goes
   * into {@code found} with its size. The UTF-8 bytes of the last key it covers, so that a wanted key up to it that it
   * didn't show holds no object; {@code null} when it couldn't list.
   */
  private byte[] listed(S3Api.Call c, String bucket, String prefix, String after, String until, Set<String> wanted,
      Map<String, Long> found) {
    byte[] end = until.getBytes(StandardCharsets.UTF_8);
    byte[] covered = null;
    String token = null;
    for (int page = 0; page < MAX_LOOK_PAGES && enough(c); page++) {
      S3Request r = S3Request.of("ListObjectsV2", "GET", bucket, null).param("list-type", "2")
          .param("max-keys", "1000").param("encoding-type", "url");
      if (!prefix.isEmpty()) {
        r = r.param("prefix", prefix);
      }
      r = token != null ? r.param("continuation-token", token) : r.param("start-after", after);
      S3Api.Answer a;
      Element root;
      try {
        a = api.send(c, r, SessionPolicies.read(c.settings(), S3Tools.LIST_OBJECTS), Reads.MAX_LIST);
        if (a.status() != 200 || a.truncated()) {
          return covered;
        }
        root = S3Xml.parse(a.body());
      } catch (ConnectorException | IOException e) {
        return covered;
      }
      if (!S3Xml.name(root).equals("ListBucketResult")) {
        return covered;
      }
      boolean encoded = "url".equalsIgnoreCase(S3Xml.text(root, "EncodingType"));
      String lastKey = null;
      for (Element o : S3Xml.children(root, "Contents")) {
        String key = Reads.decode(S3Xml.text(o, "Key"), encoded);
        if (key == null) {
          continue;
        }
        lastKey = key;
        if (!wanted.contains(key)) {
          continue;
        }
        long size;
        try {
          size = Long.parseLong(String.valueOf(S3Xml.text(o, "Size")).strip());
        } catch (NumberFormatException e) {
          size = -1;
        }
        found.put(key, size);
      }
      boolean more = "true".equalsIgnoreCase(S3Xml.text(root, "IsTruncated"));
      token = S3Xml.text(root, "NextContinuationToken");
      if (!more || token == null || token.isBlank()) {
        // Nothing after the last key shown: every key of the call is covered.
        return end;
      }
      if (lastKey != null) {
        covered = lastKey.getBytes(StandardCharsets.UTF_8);
        if (Arrays.compareUnsigned(covered, end) >= 0) {
          return covered;
        }
      }
    }
    return covered;
  }

  /** Whether {@code prepare} has time left for one more look. */
  private static boolean enough(S3Api.Call c) {
    return c.ctx().remaining().compareTo(LOOK_RESERVE) > 0;
  }

  private static String shorten(String s, int max) {
    return s.length() <= max ? s : s.substring(0, max - 1) + "…";
  }

  // ── Execution ───────────────────────────────────────────────────────────────────────────────────────────────

  @Override
  public ToolResult execute(ToolCall call, ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx)
      throws ConnectorException {
    S3Settings s = S3Settings.of(cfg);
    S3Api.Call c = new S3Api.Call(cfg, s, secrets, ctx);
    try {
      return switch (call.tool()) {
        case S3Tools.LIST_BUCKETS -> reads.listBuckets(c, arguments(call, ctx));
        case S3Tools.GET_BUCKET -> buckets.read(c, arguments(call, ctx));
        case S3Tools.LIST_OBJECTS -> reads.listObjects(c, arguments(call, ctx));
        case S3Tools.LIST_OBJECT_VERSIONS -> reads.listObjectVersions(c, arguments(call, ctx));
        case S3Tools.HEAD_OBJECT -> reads.headObject(c, arguments(call, ctx));
        case S3Tools.GET_OBJECT_TAGS -> reads.getObjectTags(c, arguments(call, ctx));
        case S3Tools.READ_OBJECT -> reads.readObject(c, arguments(call, ctx));
        case S3Tools.PUT_OBJECT, S3Tools.PUT_OBJECT_TAGS, S3Tools.COPY_OBJECT, S3Tools.DELETE_OBJECT -> change(c, call);
        case S3Tools.DELETE_OBJECTS -> deleteMany(c, call);
        default -> throw ConnectorException.badInput(manifest.name() + " has no tool " + call.tool() + ".");
      };
    } catch (Refusal r) {
      throw r.toException();
    }
  }

  /** The arguments of a read that runs: the approved request's (a read an endpoint put in Approval), or the call's. */
  private static JsonNode arguments(ToolCall call, ExecContext ctx) throws ConnectorException {
    if (ctx.approved() && ctx.approvedPayload().isPresent() && ctx.approvedPayload().get().has("arguments")) {
      JsonNode payload = ctx.approvedPayload().get();
      if (!call.tool().equals(payload.path("tool").asString(""))) {
        throw ConnectorException.badInput("The approved request is for another tool. Not executed.");
      }
      return payload.get("arguments");
    }
    return call.arguments();
  }

  /**
   * An approved change: built again from the call and the connection, compared with the payload the person approved,
   * then sent once under the session policy of its one action. A lost answer is {@code OUTCOME_UNKNOWN}.
   */
  private ToolResult change(S3Api.Call c, ToolCall call) throws ConnectorException, Refusal {
    ExecContext ctx = c.ctx();
    if (S3Tools.PUT_OBJECT.equals(call.tool()) && call.arguments().has("base64") && ctx.approvalId().isEmpty()) {
      throw ConnectorException.denied("A person must approve this binary upload.");
    }
    if (!ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + call.tool() + " changes data, so a person approves it "
          + "first.");
    }
    S3Settings s = c.settings();
    Change ch = Change.of(call.tool(), call.arguments(), s, ctx.limits().maxRequestBytes());
    URI uri = api.uri(s, ch.request());
    JsonNode approved = ctx.approvedPayload().orElse(null);
    if (approved == null || !ch.payload(uri).equals(approved)) {
      throw ConnectorException.denied("The call doesn't match the request that was approved. Not executed.");
    }
    String policy = switch (ch.tool()) {
      case S3Tools.PUT_OBJECT -> SessionPolicies.put(s, ch.bucket(), ch.key());
      case S3Tools.PUT_OBJECT_TAGS -> SessionPolicies.putTags(s, ch.bucket(), ch.key(), ch.versionId() != null);
      case S3Tools.COPY_OBJECT -> SessionPolicies.copy(s, ch.sourceBucket(), ch.sourceKey(),
          ch.sourceVersionId() != null, ch.bucket(), ch.key());
      default -> SessionPolicies.delete(s, ch.bucket(), ch.key(), ch.versionId() != null);
    };
    S3Api.Answer a = api.send(c, ch.request(), policy, S3Api.MAX_ERROR);
    if (a.status() / 100 != 2) {
      throw S3Api.error(a, ch.request(), c, true);
    }
    ObjectNode out = F.objectNode().put("changed", true).put("operation", ch.operation())
        .put("bucket", ch.bucket()).put("key", ch.key());
    String etag = a.header("etag");
    if (ch.tool().equals(S3Tools.COPY_OBJECT) && a.body() != null && a.body().length > 0) {
      // S3 may fail a copy after its 200 status: the error is then the body.
      Element root;
      try {
        root = S3Xml.parse(a.body());
      } catch (IOException e) {
        throw ConnectorException.outcomeUnknown("The answer to the copy isn't S3's XML, so whether it ran is not "
            + "known. Check the object with s3_head_object before retrying.", e);
      }
      if (S3Xml.name(root).equals("Error")) {
        throw S3Api.error(new S3Api.Answer(500, a.headers(), a.body(), false), ch.request(), c, true);
      }
      etag = S3Xml.text(root, "ETag");
      String modified = S3Xml.text(root, "LastModified");
      if (modified != null) {
        out.put("lastModified", modified);
      }
    }
    if (etag != null) {
      out.put("etag", etag);
    }
    String version = a.header("x-amz-version-id");
    if (version != null) {
      out.put("versionId", version);
    }
    boolean marker = "true".equalsIgnoreCase(a.header("x-amz-delete-marker"));
    if (marker) {
      out.put("deleteMarker", true);
    }
    if (ch.tags() != null) {
      out.put("tags", ch.tags().size());
    }
    String where = ch.bucket() + "/" + Names.shown(ch.key());
    String text = switch (ch.tool()) {
      case S3Tools.PUT_OBJECT -> "Wrote " + String.format(Locale.US, "%,d", ch.request().body().length) + " bytes to "
          + where + ".";
      case S3Tools.PUT_OBJECT_TAGS -> (ch.tags().isEmpty() ? "Removed every tag of " : "Set " + ch.tags().size()
          + (ch.tags().size() == 1 ? " tag on " : " tags on ")) + (ch.versionId() != null ? "version "
          + Names.shown(ch.versionId()) + " of " : "") + where + ".";
      case S3Tools.COPY_OBJECT -> "Copied " + ch.sourceBucket() + "/" + Names.shown(ch.sourceKey()) + " to " + where
          + ".";
      default -> (ch.versionId() != null ? "Deleted version " + Names.shown(ch.versionId()) + " of " : marker
          ? "Added a delete marker to " : "Deleted ") + where + ".";
    };
    return ToolResult.json(out, text);
  }

  /**
   * An approved {@code s3_delete_objects}: built again, compared with the approved payload, then sent once under the
   * session policy of its keys. S3's answer says per key what was deleted and what failed; a lost answer or a server
   * failure is {@code OUTCOME_UNKNOWN}.
   */
  private ToolResult deleteMany(S3Api.Call c, ToolCall call) throws ConnectorException, Refusal {
    ExecContext ctx = c.ctx();
    if (!ctx.approved()) {
      throw ConnectorException.denied("Not approved: " + call.tool() + " changes data, so a person approves it "
          + "first.");
    }
    S3Settings s = c.settings();
    BatchDelete b = BatchDelete.of(call.arguments(), s, ctx.limits().maxRequestBytes());
    JsonNode approved = ctx.approvedPayload().orElse(null);
    if (approved == null || !b.payload(api.uri(s, b.request())).equals(approved)) {
      throw ConnectorException.denied("The call doesn't match the request that was approved. Not executed.");
    }
    S3Api.Answer a = api.send(c, b.request(), SessionPolicies.deleteMany(s, b.bucket(), b.keys()).policy(),
        BatchDelete.MAX_ANSWER);
    if (a.status() / 100 != 2) {
      throw S3Api.error(a, b.request(), c, true);
    }
    ObjectNode out = b.result(a, c);
    return ToolResult.json(out, b.text(out));
  }

  // ── Test connection, health, describe ───────────────────────────────────────────────────────────────────────

  @Override
  public TestResult test(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    try {
      return new ConnectionTest(api, cfg, secrets, ctx).run();
    } finally {
      // The core tests an unsaved form as draft-<uuid>: nobody asks for it again, its credentials go at once.
      if (cfg.id().startsWith("draft-")) {
        onConnectionRemoved(cfg.id());
      }
    }
  }

  /**
   * Profiles and regions of this computer, or what a provider's endpoint names; signed in, the buckets
   * ({@link S3Suggestions}).
   */
  @Override
  public Suggestions suggest(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, Suggestions.Scope scope) {
    return S3Suggestions.suggest(cfg, secrets, ctx, scope, cloud, local, api);
  }

  static List<Hint> hints(Env env, S3Settings s, int visible, boolean listed) {
    List<Hint> out = new ArrayList<>();
    if (s.aws() && s.credentials().roleArn() == null) {
      out.add(new Hint(env == Env.DEV ? Severity.INFO : Severity.WARNING, "s3.no-role", "/credentials/roleArn",
          "Without a role, each call has every permission of the credentials. With a role, GateRook limits each call "
              + "to what it needs, enforced by AWS."));
    } else if (s.aws() && !s.generatedPolicy()) {
      out.add(new Hint(Severity.WARNING, "s3.no-session-policy", "/credentials/sessionPolicy",
          "Calls use the role's permissions as they are: AWS doesn't keep a read from writing."));
    }
    if (!s.aws()) {
      out.add(new Hint(Severity.INFO, "s3.key-permissions", "/credentials/accessKeyId",
          s.target() + " has no session policies: give the access key only the buckets and permissions agents "
              + "need."));
    }
    if (s.plainHttp()) {
      out.add(new Hint(env == Env.DEV ? Severity.INFO : Severity.WARNING, "s3.plain-http", "/endpoint",
          "The endpoint uses http: objects and signed requests travel unencrypted."));
    }
    if (listed && visible == 0) {
      out.add(new Hint(Severity.WARNING, "s3.no-buckets", "/buckets", s.buckets().isEmpty()
          ? "The credentials list no bucket" + (s.aws() ? " in " + s.region() : "") + "."
          : "No bucket the credentials list matches the connection's list."));
    }
    return out;
  }

  @Override
  public HealthResult health(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx) {
    try {
      return new ConnectionTest(api, cfg, secrets, ctx).health();
    } catch (ConnectorException e) {
      return HealthResult.unreachable(e.getMessage());
    }
  }

  @Override
  public Optional<JsonNode> describe(ConnectionConfig cfg, SecretResolver secrets, ExecContext ctx, String object)
      throws ConnectorException {
    S3Settings s = S3Settings.of(cfg);
    ObjectNode out = F.objectNode();
    out.put("storage", s.aws() ? "Amazon S3" : s.endpoint().toString());
    out.put("region", s.region());
    out.put("addressing", s.pathStyle() ? "path style" : "virtual-hosted style");
    if (s.buckets().isEmpty()) {
      out.put("buckets", s.aws() ? "Every bucket of the credentials' own account" : "Every bucket the credentials "
          + "may use");
    } else {
      ArrayNode a = out.putArray("buckets");
      s.buckets().forEach(a::add);
    }
    out.put("reads", "s3_list_buckets, s3_get_bucket (region, versioning, default encryption, lifecycle and CORS "
        + "rules, object lock, public access block), s3_list_objects (prefix and delimiter), s3_list_object_versions, "
        + "s3_head_object, s3_get_object_tags, and s3_read_object for up to 256 KB of an object per call");
    out.put("changes", "One s3_put_object (text or binary), s3_put_object_tags (the whole tag set), s3_copy_object, "
        + "s3_delete_object or s3_delete_objects (up to 100 keys of one bucket) per call, after approval");
    if (object != null && !object.isBlank()) {
      out.put("bucket", "Call s3_list_objects with bucket " + object + ".");
    }
    return Optional.of(out);
  }

  @Override
  public void onConnectionChanged(String connectionId) {
    cloud.evict(connectionId);
    api.forget(connectionId);
  }

  @Override
  public void onConnectionRemoved(String connectionId) {
    cloud.evict(connectionId);
    api.forget(connectionId);
  }
}
