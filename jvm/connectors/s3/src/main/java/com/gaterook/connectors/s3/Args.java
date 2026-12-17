package com.gaterook.connectors.s3;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import tools.jackson.databind.JsonNode;

/**
 * The arguments of the S3 tools as values the connector may send: every name checked by {@link Names}, every bucket
 * against the connection's list. {@code classify} and {@code execute} read a call through the same methods, so what
 * was let through is what runs.
 */
final class Args {

  private Args() {}

  /** A string argument, or {@code null} when absent or {@code null}. */
  static String text(JsonNode a, String field) throws Refusal {
    JsonNode n = a.get(field);
    if (n == null || n.isNull()) {
      return null;
    }
    if (!n.isString()) {
      throw Refusal.badArgument(field + " must be a string");
    }
    return n.asString();
  }

  /** A bucket of the connection: a valid name on its list. */
  static String bucket(JsonNode a, String field, S3Settings s) throws Refusal {
    String bucket = text(a, field);
    String problem = Names.bucketProblem(bucket, s.aws());
    if (problem != null) {
      throw new Refusal("bad-argument", problem + ".", "Call s3_list_buckets to see the buckets.");
    }
    if (!s.allows(bucket)) {
      throw new Refusal("bucket-not-allowed", bucket + " isn't one of the buckets agents may use on this "
          + "connection.", "Call s3_list_buckets to see the buckets you can use.");
    }
    return bucket;
  }

  /** An object key; {@code write}: a key a change creates, without invisible characters. */
  static String key(JsonNode a, String field, boolean write) throws Refusal {
    String key = text(a, field);
    String problem = write ? Names.newKeyProblem(key) : Names.keyProblem(key);
    if (problem != null) {
      throw Refusal.badArgument(problem);
    }
    return key;
  }

  static String version(JsonNode a, String field) throws Refusal {
    String v = text(a, field);
    if (v != null && v.isEmpty()) {
      return null;
    }
    String problem = Names.versionProblem(v);
    if (problem != null) {
      throw Refusal.badArgument(field + " isn't an S3 version id");
    }
    return v;
  }

  /** User metadata: lower-case names, printable ASCII values, 2 KB in all; {@code null} when absent. */
  static Map<String, String> metadata(JsonNode a) throws Refusal {
    JsonNode m = a.get("metadata");
    if (m == null || m.isNull()) {
      return null;
    }
    if (!m.isObject()) {
      throw Refusal.badArgument("metadata must be an object of names and texts");
    }
    Map<String, String> out = new TreeMap<>();
    int bytes = 0;
    for (Map.Entry<String, JsonNode> e : m.properties()) {
      String name = e.getKey();
      String problem = Names.metadataNameProblem(name);
      if (problem != null) {
        throw Refusal.badArgument(problem);
      }
      if (!e.getValue().isString()) {
        throw Refusal.badArgument("The metadata value of " + name + " must be a string");
      }
      String value = e.getValue().asString();
      problem = Names.metadataValueProblem(name, value);
      if (problem != null) {
        throw Refusal.badArgument(problem);
      }
      bytes += name.getBytes(StandardCharsets.UTF_8).length + value.getBytes(StandardCharsets.UTF_8).length;
      out.put(name, value);
    }
    if (bytes > Names.MAX_METADATA_BYTES) {
      throw Refusal.badArgument("The metadata has " + bytes + " bytes; S3 takes " + Names.MAX_METADATA_BYTES);
    }
    return out;
  }

  /**
   * The tag set of {@code s3_put_object_tags}: at most {@value Names#MAX_TAGS} names and texts {@link Names} accepts,
   * sorted by name so that the same call always makes the same body; empty removes every tag.
   */
  static SortedMap<String, String> tags(JsonNode a, String field) throws Refusal {
    JsonNode t = a.get(field);
    if (t == null || t.isNull()) {
      throw Refusal.badArgument("s3_put_object_tags needs " + field + ": an object of tag names and texts, {} to "
          + "remove every tag");
    }
    if (!t.isObject()) {
      throw Refusal.badArgument(field + " must be an object of tag names and texts, such as {\"env\": \"test\"}");
    }
    SortedMap<String, String> out = new TreeMap<>();
    for (Map.Entry<String, JsonNode> e : t.properties()) {
      String name = e.getKey();
      String problem = Names.tagKeyProblem(name);
      if (problem != null) {
        throw Refusal.badArgument(problem);
      }
      if (!e.getValue().isString()) {
        throw Refusal.badArgument("The value of the tag " + Names.shown(name) + " must be a string");
      }
      String value = e.getValue().asString();
      problem = Names.tagValueProblem(name, value);
      if (problem != null) {
        throw Refusal.badArgument(problem);
      }
      out.put(name, value);
    }
    if (out.size() > Names.MAX_TAGS) {
      throw Refusal.badArgument("S3 keeps at most " + Names.MAX_TAGS + " tags on an object; " + field + " has "
          + out.size());
    }
    return out;
  }

  /**
   * The keys of {@code s3_delete_objects}: 1 to {@code max} object keys, each as {@code s3_delete_object} takes it and
   * XML can carry, none twice, in the order given.
   */
  static List<String> keys(JsonNode a, String field, int max) throws Refusal {
    JsonNode k = a.get(field);
    if (k == null || k.isNull() || !k.isArray() || k.isEmpty()) {
      throw Refusal.badArgument(field + " lists the keys of the objects to delete: 1 to " + max + " of them");
    }
    if (k.size() > max) {
      throw Refusal.badArgument(field + " lists " + k.size() + " keys; one call deletes at most " + max);
    }
    List<String> out = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (JsonNode n : k) {
      String at = field + "[" + out.size() + "]";
      if (!n.isString()) {
        throw Refusal.badArgument(at + " must be a string");
      }
      String key = n.asString();
      String problem = Names.keyProblem(key);
      if (problem == null) {
        problem = Names.xmlProblem(key);
      }
      if (problem != null) {
        throw Refusal.badArgument(at + ": " + problem);
      }
      if (!seen.add(key)) {
        throw Refusal.badArgument(field + " lists " + Names.shown(key) + " twice");
      }
      out.add(key);
    }
    return List.copyOf(out);
  }

  /** A non-negative integer argument, {@code dflt} when absent. */
  static long number(JsonNode a, String field, long dflt, long min, long max) throws Refusal {
    JsonNode n = a.get(field);
    if (n == null || n.isNull()) {
      return dflt;
    }
    if (!n.isIntegralNumber() || !n.canConvertToLong() || n.asLong() < min || n.asLong() > max) {
      throw Refusal.badArgument(field + " must be a whole number from " + min + " to " + max);
    }
    return n.asLong();
  }

  static boolean flag(JsonNode a, String field, boolean dflt) throws Refusal {
    JsonNode n = a.get(field);
    if (n == null || n.isNull()) {
      return dflt;
    }
    if (!n.isBoolean()) {
      throw Refusal.badArgument(field + " must be true or false");
    }
    return n.asBoolean();
  }
}
