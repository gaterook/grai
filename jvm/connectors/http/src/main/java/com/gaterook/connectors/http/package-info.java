/**
 * HTTP API connector ({@code http}), report 10.
 *
 * <p>{@code http_get} (GET and HEAD) and {@code http_request} (any method; POST, PUT, PATCH and DELETE always wait
 * for approval of the exact request) through the egress guard: base URLs of the connection intersected with the
 * environment's allowlist, no metadata or unapproved private addresses, no redirects. On the GraphQL paths a person
 * declares, {@code http_graphql} and {@code http_graphql_schema} send queries as reads and
 * {@code http_graphql_mutation} sends a mutation a person approves; {@code GraphqlDocument} parses each document
 * before anything is sent. Step C9 implements execution and the OpenAPI template kind.
 */
package com.gaterook.connectors.http;
