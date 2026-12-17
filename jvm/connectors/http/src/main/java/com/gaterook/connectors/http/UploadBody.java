package com.gaterook.connectors.http;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/** An inline binary body or a deterministic multipart form. Names never refer to local files. */
record UploadBody(byte[] bytes, String contentType) {
  static final int MAX_BYTES = 256 * 1024;
  private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}");
  private static final Pattern MEDIA = Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9.+-]{0,63}/[a-zA-Z0-9][a-zA-Z0-9.+-]{0,63}");
  private static final Set<String> PART_FIELDS = Set.of("name", "filename", "text", "base64", "contentType");

  static UploadBody binary(JsonNode data, JsonNode type) throws Refusal {
    return new UploadBody(decode(data), media(type, "application/octet-stream"));
  }

  static UploadBody multipart(JsonNode parts) throws Refusal {
    if (!parts.isArray() || parts.isEmpty() || parts.size() > 16) throw invalid();
    record Part(String header, byte[] data) {}
    var validated = new ArrayList<Part>(parts.size());
    int totalBytes = 0;
    for (var part : parts) {
      String name = part.path("name").asString("");
      if (!part.isObject() || !PART_FIELDS.containsAll(part.propertyNames()) || !NAME.matcher(name).matches()
          || part.has("text") == part.has("base64")) throw invalid();
      String disposition = "Content-Disposition: form-data; name=\"" + name + "\"";
      if (part.has("filename")) {
        String filename = part.path("filename").asString("");
        if (!NAME.matcher(filename).matches()) throw invalid();
        disposition += "; filename=\"" + filename + "\"";
      }
      byte[] data;
      boolean text = part.has("text");
      if (text) {
        if (!part.get("text").isString() || part.get("text").asString().length() > MAX_BYTES) throw invalid();
        data = part.get("text").asString().getBytes(StandardCharsets.UTF_8);
      } else {
        data = decode(part.get("base64"));
      }
      String header = disposition + "\r\nContent-Type: "
          + media(part.get("contentType"), text ? "text/plain" : "application/octet-stream") + "\r\n\r\n";
      totalBytes += header.length() + data.length;
      if (totalBytes > MAX_BYTES) throw invalid();
      validated.add(new Part(header, data));
    }
    // Frame each part before hashing so boundary selection depends only on the validated wire representation.
    MessageDigest digest;
    try {
      digest = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
    for (var part : validated) {
      digest.update(part.header().getBytes(StandardCharsets.US_ASCII));
      digest.update(java.nio.ByteBuffer.allocate(Integer.BYTES).putInt(part.data().length).array());
      digest.update(part.data());
    }
    String boundary = "gaterook-" + HexFormat.of().formatHex(digest.digest(), 0, 24);
    if (totalBytes + validated.size() * (boundary.length() + 6) + boundary.length() + 6 > MAX_BYTES) throw invalid();
    var output = new ByteArrayOutputStream();
    for (var part : validated) {
      if (new String(part.data(), StandardCharsets.ISO_8859_1).contains("--" + boundary)) throw invalid();
      output.writeBytes(("--" + boundary + "\r\n" + part.header()).getBytes(StandardCharsets.US_ASCII));
      output.writeBytes(part.data());
      output.writeBytes(new byte[] {'\r', '\n'});
    }
    output.writeBytes(("--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII));
    return new UploadBody(output.toByteArray(), "multipart/form-data; boundary=" + boundary);
  }

  private static String media(JsonNode type, String fallback) throws Refusal {
    if (type == null) return fallback;
    if (!type.isString() || !MEDIA.matcher(type.asString()).matches()) throw invalid();
    return type.asString();
  }

  private static byte[] decode(JsonNode input) throws Refusal {
    if (!input.isString() || input.asString().length() > 4 * ((MAX_BYTES + 2) / 3)) throw invalid();
    try {
      byte[] bytes = Base64.getDecoder().decode(input.asString());
      if (bytes.length > MAX_BYTES || !Base64.getEncoder().encodeToString(bytes).equals(input.asString())) throw invalid();
      return bytes;
    } catch (IllegalArgumentException e) {
      throw invalid();
    }
  }

  private static Refusal invalid() {
    return Refusal.of("invalid-request", "Supply a bounded inline upload (256 KiB), canonical base64, "
        + "simple names, and one text or binary value per multipart part.");
  }
}
