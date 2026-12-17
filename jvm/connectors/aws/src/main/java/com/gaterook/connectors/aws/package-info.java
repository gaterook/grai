/**
 * AWS connector ({@code aws}), report 09: resources through Cloud Control (List/Get) and CloudWatch metrics and
 * alarms (RPCv2 CBOR), read with AssumeRole + ExternalId and a generated read-only session policy. An
 * ExecutionInterceptor allowlist stops every other operation before the network; the environment's Cloud policy
 * (services, regions, ARN masks) narrows what agents see, and configuration that holds secrets is masked before the
 * core's masker runs. Any operation of the AWS API catalog is called through {@code aws_api_read} and
 * {@code aws_api_change}, and {@code aws_lambda_invoke} runs one pinned version of a Lambda function after a person
 * approves it.
 */
package com.gaterook.connectors.aws;
