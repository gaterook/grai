/**
 * Amazon DynamoDB ({@code dynamodb}): tables, Query, Scan and PartiQL SELECT as reads, one approved PartiQL INSERT,
 * UPDATE or DELETE, or one BatchWriteItem or TransactWriteItems of puts and deletes, per change (docs/dynamodb.md).
 * DynamoDB's JSON API is signed with SigV4; with an IAM role every call carries a session policy that AWS enforces. A
 * dev connection may send its requests to DynamoDB Local or LocalStack on this computer instead.
 */
package com.gaterook.connectors.dynamodb;
