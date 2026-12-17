package com.gaterook.connectors.cloudflare;

import com.gaterook.connector.api.ConnectorException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Workers KV namespaces as agents name them: by their 32-character ID, or by their title, which is unique in an
 * account. A title is looked up in the account's list of namespaces; text of 32 characters 0-9 and a-f is always an ID.
 * Nothing is kept between calls: an approved change resolves its namespace again, and its request then names the ID
 * that the approval showed, or it doesn't match and is refused.
 */
final class KvNamespaces {

  /** Namespaces per page of the list, Cloudflare's largest page. */
  static final int PER_PAGE = 1_000;
  /** Pages read at most to find a title. */
  static final int PAGES = 5;

  private KvNamespaces() {}

  /** A namespace as agents name it: by ID or by title, exactly one of them. */
  record Ref(String id, String title) {

    /** The reference in {@code field}, checked without I/O; {@code null} when the call names none. */
    static Ref parse(ObjectNode args, String field) throws Refusal {
      String text = Args.string(args, field, 512);
      if (text == null) {
        return null;
      }
      return Args.HEX32.matcher(text).matches() ? new Ref(text, null) : new Ref(null, text);
    }

    String text() {
      return id != null ? id : title;
    }
  }

  /**
   * The namespace Cloudflare answered for a reference.
   *
   * @param urlDecoding Cloudflare's {@code supports_url_encoding}: whether a key written on the URL is URL-decoded
   *                    before it is stored; {@code null} when Cloudflare didn't say
   */
  record Namespace(String id, String title, Boolean urlDecoding) {

    ObjectNode node() {
      return Answers.F.objectNode().put("id", id).put("title", title);
    }

    /** {@code CACHE (0f2a…)} for the approver. */
    String text() {
      return title.isEmpty() ? id : title + " (" + id + ")";
    }
  }

  /** The namespace of a reference: by ID ({@code GET …/namespaces/{id}}) or by title in the account's list. */
  static Namespace resolve(Call c, Ref ref) throws ConnectorException {
    return ref.id() != null ? byId(c, ref.id()) : byTitle(c, ref.title());
  }

  /** The ID of a reference, looked up only for a title: a read by ID sends its request at once. */
  static String id(Call c, Ref ref) throws ConnectorException {
    return ref.id() != null ? ref.id() : byTitle(c, ref.title()).id();
  }

  static void checkEncoding(Namespace namespace, String key) throws ConnectorException {
    if (!CloudflareApi.encode(key).equals(key) && !Boolean.TRUE.equals(namespace.urlDecoding())) {
      throw ConnectorException.badInput((namespace.urlDecoding() == null ? "Cloudflare doesn't say whether KV "
          + "namespace " + namespace.text() + " URL-decodes keys in its URLs" : "KV namespace "
          + namespace.text() + " doesn't URL-decode keys in its URLs (supports_url_encoding is false)")
          + ", so key " + Args.abbreviate(key) + ", which has to be percent-encoded there, could resolve to its "
          + "encoded name. Use a key of letters, digits and - . _ ~, or use a namespace that decodes URL keys.");
    }
  }

  private static Namespace byId(Call c, String id) throws ConnectorException {
    String account = c.settings().accountId();
    JsonNode n;
    try {
      n = c.api().get(c, c.api().uri("accounts", account, "storage", "kv", "namespaces", id), "Workers KV").result();
    } catch (CloudflareApi.CloudflareException e) {
      if (e.status == 404) {
        throw ConnectorException.badInput("Cloudflare shows no KV namespace " + id + " in account " + account
            + " to this token. List them with cloudflare_kv view namespaces.");
      }
      throw e;
    }
    return namespace(n, id);
  }

  private static Namespace byTitle(Call c, String title) throws ConnectorException {
    String account = c.settings().accountId();
    for (int page = 1; page <= PAGES; page++) {
      Map<String, String> q = new LinkedHashMap<>();
      q.put("page", String.valueOf(page));
      q.put("per_page", String.valueOf(PER_PAGE));
      CloudflareApi.Answer a = c.api().get(c, c.api().uri(List.of("accounts", account, "storage", "kv",
          "namespaces"), q), "Workers KV");
      for (JsonNode n : a.result()) {
        if (title.equals(n.path("title").asString(null))) {
          return namespace(n, n.path("id").asString(""));
        }
      }
      if (a.result().size() < PER_PAGE || page >= a.info().path("total_pages").asInt(page)) {
        break;
      }
    }
    throw ConnectorException.badInput("Cloudflare shows no KV namespace titled \"" + Args.abbreviate(title)
        + "\" in account " + account + " to this token. List them with cloudflare_kv view namespaces.");
  }

  private static Namespace namespace(JsonNode n, String id) throws ConnectorException {
    String nid = n.path("id").asString("");
    if (!Args.HEX32.matcher(nid).matches() || !nid.equals(id)) {
      throw ConnectorException.resourceError("Cloudflare answered with a KV namespace GateRook can't read.", null);
    }
    JsonNode decoding = n.path("supports_url_encoding");
    return new Namespace(nid, n.path("title").asString(""), decoding.isBoolean() ? decoding.asBoolean() : null);
  }
}
