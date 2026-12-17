/**
 * Google BigQuery ({@code bigquery}): datasets, tables, row previews, dry runs and GoogleSQL SELECT as reads, one
 * approved DML or DDL statement per change (docs/bigquery.md). Every statement is first checked by BigQuery's free dry
 * run: its type, the tables it reads and the bytes it would process, run with that limit as
 * {@code maximumBytesBilled}. A preview reads stored rows through {@code tabledata.list}, which runs no query.
 */
package com.gaterook.connectors.bigquery;
