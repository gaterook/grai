/**
 * MongoDB connector ({@code mongodb}), report 05.
 *
 * <p>{@code mongo_find}, {@code mongo_aggregate}, {@code mongo_count} and {@code mongo_explain} are read-only;
 * {@code mongo_explain} runs the query only with {@code executionStats}. {@code mongo_insert}, {@code mongo_update},
 * {@code mongo_update_many}, {@code mongo_delete}, {@code mongo_delete_many}, {@code mongo_create_index},
 * {@code mongo_drop_index} and {@code mongo_drop_collection} are mutations requiring approval by default. Namespace
 * checks, recursive rejection of {@code $out}/{@code $merge} and server-side JavaScript, explicit update
 * operator/stage allowlists, the request size of an insert and the refusal of the {@code _id} index and of
 * {@code system.*} collections run before execution. Approved calls execute their canonical payload on the primary,
 * never retried; a change that may have reached the server and failed without an answer is an unknown outcome.
 */
package com.gaterook.connectors.mongodb;
