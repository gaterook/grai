package com.gaterook.connectors.http;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Determine the operation on the actual signed AWS request before releasing credentials. */
final class AwsOperationGuard {
  private static final Set<String> ATHENA_JOBS = Set.of("listqueryexecutions", "getqueryexecution",
      "batchgetqueryexecution", "stopqueryexecution", "getqueryresults", "getqueryresultsstream", "getqueryruntimestatistics");
  private static final Set<String> REDSHIFT_JOBS = Set.of("liststatements", "describestatement",
      "cancelstatement", "getstatementresult", "getstatementresultv2");
  private static final Set<String> CONTROL_SERVICES = Set.of("cloudformation", "cloudcontrol", "cloudcontrolapi");
  private static final Set<String> JSON_TYPES = Set.of("application/json", "application/x-amz-json-1.0",
      "application/x-amz-json-1.1");

  private AwsOperationGuard() {}

  static void validate(String service, PlannedRequest request) throws Refusal {
    boolean control = CONTROL_SERVICES.contains(service);
    if (!control && !service.equals("athena") && !service.equals("redshift-data")) return;

    if (!request.url().encodedPath().equals("/") || !(request.method().equals("POST") || request.method().equals("GET"))) {
      throw ambiguous();
    }
    List<String> targets = new ArrayList<>();
    List<String> actions = new ArrayList<>();
    for (var header : request.headers()) {
      if (header.name().equalsIgnoreCase("X-Amz-Target")) targets.add(header.value());
      if (header.name().equalsIgnoreCase("Content-Encoding") && !header.value().equalsIgnoreCase("identity")) {
        throw ambiguous();
      }
    }
    for (int i = 0; i < request.url().querySize(); i++) {
      if (request.url().queryParameterName(i).equalsIgnoreCase("Action")) {
        actions.add(request.url().queryParameterValue(i));
        if (actions.size() > 1) throw ambiguous();
      }
    }
    String type = request.contentType() == null ? "" : request.contentType().toLowerCase(Locale.ROOT);
    // The Query decoder and AWS must see the same form bytes.
    type = type.replaceFirst(";\\s*charset=\"?utf-8\"?\\s*$", "").strip();
    if (targets.size() == 1) {
      String target = targets.getFirst();
      int separator = target.indexOf('.');
      if (!request.method().equals("POST") || !actions.isEmpty() || separator < 1 || !target.matches("[A-Za-z0-9_]+\\.[A-Za-z][A-Za-z0-9]*")
          || (request.body() != null && !JSON_TYPES.contains(type))) throw ambiguous();
      String namespace = target.substring(0, separator);
      if (service.equals("athena") && !namespace.equals("AmazonAthena")
          || service.equals("redshift-data") && !namespace.equals("RedshiftData")
          || control && !namespace.equals("CloudApiService")) throw ambiguous();
      String operation = target.substring(separator + 1).toLowerCase(Locale.ROOT);
      check(service, operation);
      return;
    }
    if (!control || !targets.isEmpty()) throw ambiguous();
    if (request.body() != null) {
      if (!type.equals("application/x-www-form-urlencoded")) throw ambiguous();
      String form = new String(request.body(), StandardCharsets.UTF_8);
      // AWS Query carries a single action across URI and form. Decode names as well as values.
      try {
        for (int start = 0; start < form.length();) {
          int amp = form.indexOf('&', start);
          int end = amp < 0 ? form.length() : amp;
          int eq = form.indexOf('=', start);
          if (eq < start || eq >= end) throw ambiguous();
          String name = URLDecoder.decode(form.substring(start, eq), StandardCharsets.UTF_8);
          if (name.equalsIgnoreCase("Action")) {
            actions.add(URLDecoder.decode(form.substring(eq + 1, end), StandardCharsets.UTF_8));
            if (actions.size() > 1) throw ambiguous();
          }
          start = end + 1;
        }
      } catch (IllegalArgumentException e) {
        throw ambiguous();
      }
    }
    if (actions.size() != 1 || actions.getFirst() == null || !actions.getFirst().matches("[A-Za-z][A-Za-z0-9]*")) {
      throw ambiguous();
    }
    check(service, actions.getFirst().toLowerCase(Locale.ROOT));
  }

  private static void check(String service, String operation) throws Refusal {
    if (service.equals("athena") && ATHENA_JOBS.contains(operation)
        || service.equals("redshift-data") && REDSHIFT_JOBS.contains(operation)) {
      throw Refusal.of("invalid-request", "Use the warehouse connector to manage the calling client's jobs.");
    }
    // A stack template, change set or Cloud Control document can act on several resource types.
    boolean controlRead = operation.startsWith("get") || operation.startsWith("list") || operation.startsWith("describe")
        || operation.equals("validatetemplate") || operation.equals("estimatetemplatecost");
    if (CONTROL_SERVICES.contains(service) && !controlRead) {
      throw Refusal.of("invalid-request", "Use the AWS connector to verify the resource type for an infrastructure change.");
    }
  }

  private static Refusal ambiguous() {
    return Refusal.of("invalid-request", "Provide one unambiguous AWS operation or use the service's dedicated connector.");
  }
}
