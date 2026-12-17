package com.gaterook.connectors.aws;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.Limits;
import com.gaterook.connectors.support.PrettyJson;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.core.SerializableString;
import tools.jackson.core.io.CharacterEscapes;
import tools.jackson.core.io.SerializedString;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One call of {@code aws_lambda_invoke}, checked without I/O — the same checks in {@code classify},
 * {@code describeAction}, {@code prepare} and {@code execute}: the function as a name, a partial ARN or an ARN (a
 * qualifier after it agrees with {@code qualifier}), an ARN's account (the connection's) and region (one of the
 * connection's, allowed by the policy, the call's), the Lambda service allowed by the Cloud policy, the resource masks
 * (which need the session policy AWS enforces, as for {@code aws_api_change}), the invocation type, and the payload:
 * any JSON value, at most {@value #MAX_PAYLOAD} bytes and the call's request size. {@code $LATEST} is the unqualified
 * function, so it is never a qualifier here. The note never enters the request.
 *
 * <p>The payload goes out as compact JSON with its invisible characters (bidi controls, zero-width characters, C1
 * controls, line separators) escaped as {@code \\uXXXX}: a JSON parser reads them back as the same text, and the
 * approver sees each of them in the indented copy the approval shows.
 */
final class LambdaInvokeRequest {

  static final String TOOL = "aws_lambda_invoke";
  /** The largest payload sent: Lambda's limit of an asynchronous call, a fraction of a synchronous call's 6 MB. */
  static final int MAX_PAYLOAD = 256 * 1024;
  static final String REQUEST_RESPONSE = "RequestResponse";
  static final String EVENT = "Event";
  static final String LATEST = "$LATEST";

  /** The fields of {@link #request} that must be equal in the approved request. */
  static final List<String> COMPARED = List.of("tool", "region", "function", "qualifier", "invocationType", "logType",
      "payloadSha256");

  private static final Set<String> ARGS = Set.of("connection", "function", "qualifier", "payload", "invocationType",
      "logTail", "region", "note");
  private static final String NAME = "[A-Za-z0-9_-]{1,64}";
  private static final String QUALIFIER = "\\$LATEST|[A-Za-z0-9_-]{1,128}";
  /** A function's ARN, its qualifier optional: partition, region, account, name, qualifier. */
  static final Pattern ARN = Pattern.compile("^arn:(aws|aws-cn|aws-us-gov):lambda:([a-z]{2}(?:-[a-z]+)+-\\d+):"
      + "(\\d{12}):function:(" + NAME + ")(?::(" + QUALIFIER + "))?$");
  private static final Pattern PARTIAL = Pattern.compile("^(\\d{12}):function:(" + NAME + ")(?::(" + QUALIFIER
      + "))?$");
  private static final Pattern PLAIN = Pattern.compile("^(" + NAME + ")(?::(" + QUALIFIER + "))?$");
  private static final Pattern QUALIFIER_ONLY = Pattern.compile("^(?:" + QUALIFIER + ")$");
  private static final JsonNodeFactory F = JsonNodeFactory.instance;
  private static final JsonMapper JSON = JsonMapper.builder().build();
  /** The payload as it goes on the wire. */
  private static final ObjectWriter WIRE = JSON.writer().with(new VisibleEscapes());
  /** The payload as the approver reads it: the same escapes, indented. */
  private static final ObjectWriter PRETTY = PrettyJson.writer(JSON).with(new VisibleEscapes());

  private final String region;
  private final String named;
  private final String name;
  private final String account;
  private final String qualifier;
  private final JsonNode payload;
  private final String body;
  private final boolean event;
  private final boolean logTail;

  private LambdaInvokeRequest(String region, String named, String name, String account, String qualifier,
      JsonNode payload, String body, boolean event, boolean logTail) {
    this.region = region;
    this.named = named;
    this.name = name;
    this.account = account;
    this.qualifier = qualifier;
    this.payload = payload;
    this.body = body;
    this.event = event;
    this.logTail = logTail;
  }

  /**
   * The checked call.
   *
   * @param p      the environment's Cloud policy as {@code classify} saw it, or {@code null} for the approval preview
   *               of {@code describeAction}, which has none: {@code classify} has applied it already
   * @param limits the call's limits ({@code null} when unknown): the payload fits its request size
   */
  static LambdaInvokeRequest of(JsonNode args, ConnectionConfig cfg, Settings s, AwsPolicy p, Limits limits)
      throws Refusal {
    for (String key : args.propertyNames()) {
      if (!ARGS.contains(key)) {
        throw new Refusal("bad_input", TOOL + " has no argument " + Requests.abbreviate(key) + ".", null);
      }
    }
    JsonNode fn = args.get("function");
    if (fn == null || !fn.isString() || fn.asString().isBlank()) {
      throw new Refusal("bad_input", "function is required: the function's name, a partial ARN or its ARN.", null);
    }
    String given = fn.asString().strip();
    Requests.printable(given, "function");
    String partition = null;
    String arnRegion = null;
    String account = null;
    String name;
    String inName;
    String named;
    Matcher m;
    if ((m = ARN.matcher(given)).matches()) {
      partition = m.group(1);
      arnRegion = m.group(2);
      account = m.group(3);
      name = m.group(4);
      inName = m.group(5);
      named = "arn:" + partition + ":lambda:" + arnRegion + ":" + account + ":function:" + name;
    } else if ((m = PARTIAL.matcher(given)).matches()) {
      account = m.group(1);
      name = m.group(2);
      inName = m.group(3);
      named = account + ":function:" + name;
    } else if ((m = PLAIN.matcher(given)).matches()) {
      name = m.group(1);
      inName = m.group(2);
      named = name;
    } else {
      throw new Refusal("bad_input", "function \"" + Requests.abbreviate(given) + "\" doesn't name a Lambda "
          + "function. Give its name (orders), a partial ARN (412398765012:function:orders) or its ARN "
          + "(arn:aws:lambda:eu-central-1:412398765012:function:orders); function URLs aren't called.", null);
    }
    String qualifier = inName;
    if (args.hasNonNull("qualifier")) {
      JsonNode q = args.get("qualifier");
      String text = q.isString() ? q.asString().strip() : "";
      if (!QUALIFIER_ONLY.matcher(text).matches()) {
        throw new Refusal("bad_input", "qualifier is a version number, $LATEST or an alias (letters, digits, - and "
            + "_).", null);
      }
      if (inName != null && !inName.equals(text)) {
        throw new Refusal("bad_input", "function names the qualifier " + inName + " and qualifier says " + text
            + ": give one.", null);
      }
      qualifier = text;
    }
    if (LATEST.equals(qualifier)) {
      qualifier = null;
    }
    String region;
    if (args.hasNonNull("region")) {
      region = args.get("region").asString("").strip();
      if (arnRegion != null && !arnRegion.equals(region)) {
        throw new Refusal("bad_input", "The function's ARN is in " + arnRegion + ", but region says "
            + Requests.abbreviate(region) + ": leave region out, or name the function in that region.", null);
      }
    } else {
      region = arnRegion != null ? arnRegion : s.firstRegion();
    }
    Requests.region(region, cfg.name(), s, p);
    if (partition != null && !partition.equals(Settings.partition(region))) {
      throw new Refusal("bad_input", "The function's ARN is in the partition " + partition + ", but " + region
          + " is in " + Settings.partition(region) + ".", null);
    }
    ApiModel model = LambdaInvoke.model();
    if (p != null) {
      Requests.service(model.iam, model.sdkId + " (" + model.name + ")", p);
    }
    model.endpoint(model.operation("Invoke"), region);
    if (account != null && s.account() != null && !account.equals(s.account())) {
      throw new Refusal("scope_not_allowed", Requests.abbreviate(given) + " is in account " + account + "; "
          + cfg.name() + " reads account " + s.account() + ".", null);
    }
    String type = REQUEST_RESPONSE;
    if (args.hasNonNull("invocationType")) {
      type = args.get("invocationType").asString("");
      if (!type.equals(REQUEST_RESPONSE) && !type.equals(EVENT)) {
        throw new Refusal("bad_input", "invocationType is RequestResponse or Event" + (type.equals("DryRun")
            ? ": DryRun isn't offered." : "."), null);
      }
    }
    boolean event = type.equals(EVENT);
    boolean tail = false;
    if (args.hasNonNull("logTail")) {
      if (!args.get("logTail").isBoolean()) {
        throw new Refusal("bad_input", "logTail is true or false.", null);
      }
      tail = args.get("logTail").asBoolean();
    }
    if (event && tail) {
      throw new Refusal("bad_input", "logTail is for RequestResponse: an Event invocation returns no log.", null);
    }
    JsonNode payload = canonical(args.has("payload") ? args.get("payload") : F.objectNode());
    String body = WIRE.writeValueAsString(payload);
    int bytes = body.getBytes(StandardCharsets.UTF_8).length;
    if (bytes > MAX_PAYLOAD) {
      throw new Refusal("bad_input", "payload has " + bytes + " bytes; " + TOOL + " sends at most "
          + (MAX_PAYLOAD / 1024) + " KB.", null);
    }
    if (limits != null && bytes > limits.maxRequestBytes()) {
      throw new Refusal("bad_input", "payload has " + bytes + " bytes; this call may send " + limits.maxRequestBytes()
          + ".", null);
    }
    String own = account != null ? account : s.account();
    LambdaInvokeRequest r = new LambdaInvokeRequest(region, named, name, own, qualifier, payload, body, event, tail);
    if (p != null && p.resourcesRestricted()) {
      if (!s.enforcedByAws()) {
        throw new Refusal("resources_need_session_policy", "The " + p.env().id() + " policy limits the resources "
            + "agents see. " + TOOL + " keeps to them only with the session policy AWS enforces, and " + cfg.name()
            + " has none (it needs a role with the generated session policy).", null);
      }
      if (ApiPolicies.resources(p.resources()).isEmpty()) {
        throw new Refusal("resource_not_allowed", "The " + p.env().id() + " policy's resource masks name no AWS "
            + "ARN, so no AWS resource is allowed.", null);
      }
      String arn = r.requestedArn();
      if (arn == null || !p.resourceAllowed(arn)) {
        throw new Refusal("resource_not_allowed", (arn == null ? Requests.abbreviate(given) : arn) + " is outside "
            + "the resources the " + p.env().id() + " policy allows.", null);
      }
    }
    if (p != null && s.enforcedByAws()) {
      if (r.functionArn() == null) {
        throw new Refusal("scope_not_allowed", "The session policy of " + cfg.name() + " names the function by its "
            + "ARN, and the connection's account isn't known.", "Ask the person to set the Account ID.");
      }
      try {
        // The invocation's session names the version that runs: checked with the longest one.
        ApiPolicies.exact(model, model.operation("GetFunctionConfiguration"), List.of(r.requestedArn()));
        ApiPolicies.exact(model, model.operation("Invoke"), List.of(r.functionArn() + ":9999999999"));
      } catch (IllegalStateException e) {
        throw new Refusal("session_policy_too_large", e.getMessage(), null);
      }
    }
    return r;
  }

  /** The same JSON as stored and read back: number types as a parser gives them. */
  static JsonNode canonical(JsonNode n) {
    return JSON.readTree(JSON.writeValueAsString(n));
  }

  /** {@code payload} as it goes on the wire: compact, invisible characters escaped. */
  static String body(JsonNode payload) {
    return WIRE.writeValueAsString(canonical(payload));
  }

  /** {@code payload} indented, for the approver. */
  static String pretty(JsonNode payload) {
    return PRETTY.writeValueAsString(payload);
  }

  static String sha256(String text) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
          .digest(text.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  String region() {
    return region;
  }

  /** The partition of the call's region. */
  String partition() {
    return Settings.partition(region);
  }

  /** The function as the agent named it, without its qualifier: a name, a partial ARN or an ARN. */
  String named() {
    return named;
  }

  String name() {
    return name;
  }

  /** The account of the function: the ARN's, else the connection's; {@code null} while neither is known. */
  String account() {
    return account;
  }

  /** A version or an alias; {@code null} for {@code $LATEST}. */
  String qualifier() {
    return qualifier;
  }

  JsonNode payload() {
    return payload;
  }

  /** The payload as it goes on the wire. */
  String body() {
    return body;
  }

  int bodyBytes() {
    return body.getBytes(StandardCharsets.UTF_8).length;
  }

  String payloadSha256() {
    return sha256(body);
  }

  boolean event() {
    return event;
  }

  String invocationType() {
    return event ? EVENT : REQUEST_RESPONSE;
  }

  boolean logTail() {
    return logTail;
  }

  /** {@code orders}, {@code orders:live}: the function as asked, for texts. */
  String label() {
    return qualifier == null ? name : name + ":" + qualifier;
  }

  /** The function's unqualified ARN, or {@code null} while its account isn't known. */
  String functionArn() {
    return account == null ? null : "arn:" + partition() + ":lambda:" + region + ":" + account + ":function:" + name;
  }

  /**
   * The ARN of the function as asked, with the qualifier — what IAM authorizes {@code GetFunctionConfiguration}
   * against — or {@code null} while the account isn't known.
   */
  String requestedArn() {
    String fn = functionArn();
    return fn == null || qualifier == null ? fn : fn + ":" + qualifier;
  }

  /**
   * The canonical request of the approval before its pins: what the agent asked, region resolved, payload with the
   * SHA-256 of its bytes. {@code execute} compares the call with it field by field.
   */
  ObjectNode request() {
    ObjectNode n = F.objectNode();
    n.put("tool", TOOL);
    n.put("region", region);
    n.put("function", named);
    if (qualifier == null) {
      n.putNull("qualifier");
    } else {
      n.put("qualifier", qualifier);
    }
    n.put("invocationType", invocationType());
    n.put("logType", logTail ? "Tail" : "None");
    n.set("payload", payload.deepCopy());
    n.put("payloadSha256", payloadSha256());
    return n;
  }

  /** The facts of the classification, shown in Activity. */
  ObjectNode facts() {
    ObjectNode facts = F.objectNode();
    facts.put("service", "lambda");
    facts.put("operation", "Invoke");
    facts.put("iamAction", "lambda:InvokeFunction");
    facts.put("region", region);
    facts.put("function", named);
    if (qualifier != null) {
      facts.put("qualifier", qualifier);
    }
    facts.put("invocationType", invocationType());
    return facts;
  }

  /**
   * Bidi controls, zero-width characters, C1 controls, line and paragraph separators and DEL as {@code \\uXXXX}: JSON
   * readers decode them to the same text, and none of them can hide or reorder what the approver reads.
   */
  static final class VisibleEscapes extends CharacterEscapes {

    private static final long serialVersionUID = 1L;

    private final int[] ascii;

    VisibleEscapes() {
      ascii = CharacterEscapes.standardAsciiEscapesForJSON();
      ascii[0x7F] = CharacterEscapes.ESCAPE_STANDARD;
    }

    @Override
    public int[] getEscapeCodesForAscii() {
      return ascii;
    }

    @Override
    public SerializableString getEscapeSequence(int ch) {
      return invisible(ch) ? new SerializedString(String.format(Locale.ROOT, "\\u%04X", ch)) : null;
    }

    static boolean invisible(int c) {
      return (c >= 0x80 && c <= 0x9F) || c == 0x00AD || c == 0x061C || (c >= 0x200B && c <= 0x200F)
          || (c >= 0x2028 && c <= 0x202E) || (c >= 0x2060 && c <= 0x2069) || c == 0xFEFF;
    }
  }
}
