/**
 * S3-compatible object storage ({@code s3}): Amazon S3, Cloudflare R2, DigitalOcean Spaces, Backblaze B2, MinIO and
 * other services that speak S3's API (docs/s3.md). Bucket and object listings, bucket settings, object versions, tags,
 * metadata and bounded text reads; one approved put, tag change, copy, delete, or delete of up to 100 objects per
 * change. Requests are signed with SigV4 and sent through the core's guarded egress; on Amazon S3 with an IAM role
 * every call carries a session policy that AWS enforces.
 */
package com.gaterook.connectors.s3;
