package com.gaterook.connectors.dynamodb;

import com.gaterook.connector.api.ConnectionConfig;
import com.gaterook.connector.api.ConnectorException;
import com.gaterook.connector.api.Env;
import com.gaterook.connectors.cloudauth.AwsSessionPolicy;
import com.gaterook.connectors.cloudauth.AwsSpec;
import com.gaterook.connectors.support.Glob;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The settings of one DynamoDB connection ({@code config.schema.json}): the region, the credentials of
 * connectors/cloud-auth, whether a generated session policy limits each call, the tables agents may use, and on a dev
 * connection a local endpoint (DynamoDB Local, LocalStack) that takes the place of AWS.
 *
 * @param tables          globs of table names ({@code orders-*}); empty: every table the credentials may read
 * @param generatedPolicy with a role: each call's session policy allows what it needs and nothing else
 * @param localEndpoint   {@code http://localhost:8000/}: the loopback endpoint requests go to instead of AWS, still
 *                        signed with SigV4; {@code null}: AWS ({@link #endpoint})
 */
record DynamoSettings(String region, AwsSpec credentials, boolean generatedPolicy, List<String> tables,
    boolean consistentReads, URI localEndpoint) {

  private static final Pattern REGION = Pattern.compile("[a-z]{2}(-[a-z]+)+-\\d+");
  /** The names of this computer a local endpoint may use: they never leave it. */
  static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]");
  static final String ENDPOINT = "/advanced/endpoint";

  static DynamoSettings of(ConnectionConfig cfg) throws ConnectorException {
    String region = cfg.string("/region");
    if (region == null || !REGION.matcher(region).matches()) {
      throw ConnectorException.badInput("Choose the AWS region of the tables, such as eu-central-1.");
    }
    AwsSpec spec;
    try {
      spec = AwsSpec.fromConfig(cfg.config(), "/credentials", region);
    } catch (IllegalArgumentException e) {
      throw ConnectorException.badInput("The AWS credentials of " + cfg.name() + " aren't complete: " + e.getMessage()
          + ".");
    }
    URI local = localEndpoint(cfg.string(ENDPOINT), cfg.env());
    if (local != null && spec.roleArn() != null) {
      throw ConnectorException.badInput("A local endpoint takes no role: GateRook would ask AWS STS for the role's "
          + "session. Leave Role to assume empty, or remove Local endpoint.");
    }
    String policy = cfg.string("/credentials/sessionPolicy");
    List<String> tables = new ArrayList<>(cfg.strings("/tables"));
    return new DynamoSettings(region, spec, !"none".equals(policy), List.copyOf(tables),
        cfg.bool("/advanced/consistentReads", false), local);
  }

  /**
   * The local endpoint a person entered, read strictly: {@code http} or {@code https}, one of the {@link #LOOPBACK}
   * names with its port, nothing else (no user, path, query or fragment), and only on a dev connection.
   *
   * @return {@code null} for none
   */
  static URI localEndpoint(String text, Env env) throws ConnectorException {
    if (text == null || text.isBlank()) {
      return null;
    }
    if (env != Env.DEV) {
      throw ConnectorException.badInput("Local endpoint is for dev connections only: on "
          + (env == null ? "this environment" : env.id()) + " requests go to AWS. Remove it, or make this a dev "
          + "connection.");
    }
    String t = text.strip();
    String example = " Enter it as http://localhost:8000 (DynamoDB Local) or http://localhost:4566 (LocalStack).";
    URI uri;
    try {
      uri = new URI(t);
    } catch (URISyntaxException e) {
      throw ConnectorException.badInput("Local endpoint isn't a URL." + example);
    }
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
    if (!scheme.equals("http") && !scheme.equals("https")) {
      throw ConnectorException.badInput("Local endpoint starts with http:// or https://." + example);
    }
    if (!LOOPBACK.contains(host)) {
      throw ConnectorException.badInput("Local endpoint is an address of this computer: localhost, 127.0.0.1 or "
          + "[::1]. GateRook sends signed requests nowhere else instead of AWS." + example);
    }
    if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
        || (uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !uri.getRawPath().equals("/"))) {
      throw ConnectorException.badInput("Enter Local endpoint without a path, query or user." + example);
    }
    if (uri.getPort() < 1 || uri.getPort() > 65_535) {
      throw ConnectorException.badInput("Local endpoint names its port." + example);
    }
    return URI.create(scheme + "://" + host + ":" + uri.getPort() + "/");
  }

  /** Whether agents may use {@code table}: on the list, or any when the list is empty. */
  boolean allows(String table) {
    if (tables.isEmpty()) {
      return true;
    }
    for (String glob : tables) {
      if (Glob.text(glob).matches(table)) {
        return true;
      }
    }
    return false;
  }

  /** {@code https://dynamodb.<region>.amazonaws.com}, or {@code .amazonaws.com.cn} in China. */
  String endpoint() {
    return "https://dynamodb." + region + ".amazonaws.com" + (region.startsWith("cn-") ? ".cn" : "");
  }

  /** Whether requests go to a {@link #localEndpoint} on this computer instead of AWS. */
  boolean local() {
    return localEndpoint != null;
  }

  /** {@code http://localhost:8000}, as people write it; {@code null} without a local endpoint. */
  String shownEndpoint() {
    if (localEndpoint == null) {
      return null;
    }
    String s = localEndpoint.toString();
    return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
  }

  /** Where requests go, for messages: {@code DynamoDB in eu-central-1} or {@code the local endpoint …}. */
  String where() {
    return local() ? "the local endpoint " + shownEndpoint() : "DynamoDB in " + region;
  }

  /** The partition of the region's ARNs. */
  private String partition() {
    return region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";
  }

  /** {@code arn:aws:dynamodb:<region>:*:table/<name>}: the table itself, in the role's account. */
  private String tableArn(String name) {
    return "arn:" + partition() + ":dynamodb:" + region + ":*:table/" + name;
  }

  boolean streamOf(String arn, String table) {
    String prefix = "arn:" + partition() + ":dynamodb:" + region + ":";
    return arn.startsWith(prefix) && arn.substring(prefix.length()).matches("[0-9]{12}:table/"
        + Pattern.quote(table) + "/stream/[A-Za-z0-9:.+-]{1,128}");
  }

  String streamPolicy(String operation, String arn) {
    return generatedPolicy
        ? AwsSessionPolicy.builder().allow(List.of("dynamodb:" + operation), List.of(arn)).toJson() : null;
  }

  private List<String> tableArns(List<String> names) {
    List<String> out = new ArrayList<>();
    for (String name : names) {
      String table = tableArn(name);
      out.add(table);
      out.add(table + "/index/*");
    }
    return out;
  }

  /** Actions of the read tools. */
  static final List<String> READ_ACTIONS = List.of("dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive",
      "dynamodb:Query", "dynamodb:Scan", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:PartiQLSelect");
  /** Actions of an approved PartiQL change. */
  static final List<String> WRITE_ACTIONS = List.of("dynamodb:PartiQLInsert", "dynamodb:PartiQLUpdate",
      "dynamodb:PartiQLDelete", "dynamodb:PartiQLSelect");

  /**
   * The session policy of reads, or {@code null} without one: the read actions on the listed tables (on every table
   * without a list) and ListTables, which has no table. STS takes at most 2,048 characters: a list too long for that
   * keeps the actions and drops the table names, AWS still allowing no write.
   */
  String readPolicy() {
    if (!generatedPolicy) {
      return null;
    }
    try {
      return AwsSessionPolicy.builder().allow(READ_ACTIONS, tables.isEmpty() ? List.of("*") : tableArns(tables))
          .allow(List.of("dynamodb:ListTables"), List.of("*")).toJson();
    } catch (IllegalStateException tooLong) {
      return AwsSessionPolicy.builder().allow(READ_ACTIONS, List.of("*"))
          .allow(List.of("dynamodb:ListTables"), List.of("*")).toJson();
    }
  }

  /** The session policy of one approved change: PartiQL writes to that table only; {@code null} without one. */
  String writePolicy(String table) {
    if (!generatedPolicy) {
      return null;
    }
    return AwsSessionPolicy.builder().allow(WRITE_ACTIONS, tableArns(List.of(table))).toJson();
  }

  /**
   * The session policy of one approved {@code BatchWriteItem}: {@code dynamodb:BatchWriteItem}, the one action the
   * operation authorizes (AWS's service authorization reference), on that table only; {@code null} without one.
   */
  String batchWritePolicy(String table) {
    return actionPolicy("BatchWriteItem", table);
  }

  String actionPolicy(String operation, String table) {
    if (!generatedPolicy) {
      return null;
    }
    return AwsSessionPolicy.builder().allow(List.of("dynamodb:" + operation), List.of(tableArn(table))).toJson();
  }

  /**
   * The session policy of one approved {@code TransactWriteItems}: IAM has no action of that name; each of its
   * actions is authorized as the item operation it is ({@code Put} as {@code dynamodb:PutItem}, {@code Delete} as
   * {@code dynamodb:DeleteItem}, a condition of either included). Exactly the actions the transaction holds, on that
   * table only; {@code null} without one. GateRook sends no {@code ConditionCheck} or {@code Update}, so neither
   * {@code dynamodb:ConditionCheckItem} nor {@code dynamodb:UpdateItem} is allowed.
   */
  String transactionPolicy(String table, boolean puts, boolean deletes) {
    if (!generatedPolicy) {
      return null;
    }
    List<String> actions = new ArrayList<>();
    if (puts) {
      actions.add("dynamodb:PutItem");
    }
    if (deletes) {
      actions.add("dynamodb:DeleteItem");
    }
    return AwsSessionPolicy.builder().allow(actions, List.of(tableArn(table))).toJson();
  }
}
