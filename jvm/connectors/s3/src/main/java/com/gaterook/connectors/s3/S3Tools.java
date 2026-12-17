package com.gaterook.connectors.s3;

import com.gaterook.connector.api.ToolDefinition;
import com.gaterook.connector.api.ToolDefinition.Annotations;
import com.gaterook.connector.api.ToolDefinition.Mode;
import com.gaterook.connector.api.ToolDefinition.Nature;
import com.gaterook.connector.api.ToolDefinition.ResultShape;
import com.gaterook.connectors.support.SchemaResources;
import java.util.List;
import java.util.Set;

/**
 * The twelve tools of the S3 connector (docs/s3.md). Listings, bucket settings, metadata, tags and bounded text reads
 * are Read only by default; a put, a tag change, a copy or a delete of one object or of several is one request a
 * person approves, exactly as it will be sent.
 */
final class S3Tools {

  static final String LIST_BUCKETS = "s3_list_buckets";
  static final String GET_BUCKET = "s3_get_bucket";
  static final String LIST_OBJECTS = "s3_list_objects";
  static final String LIST_OBJECT_VERSIONS = "s3_list_object_versions";
  static final String HEAD_OBJECT = "s3_head_object";
  static final String GET_OBJECT_TAGS = "s3_get_object_tags";
  static final String READ_OBJECT = "s3_read_object";
  static final String PUT_OBJECT = "s3_put_object";
  static final String PUT_OBJECT_TAGS = "s3_put_object_tags";
  static final String COPY_OBJECT = "s3_copy_object";
  static final String DELETE_OBJECT = "s3_delete_object";
  static final String DELETE_OBJECTS = "s3_delete_objects";

  static final Set<String> CHANGES = Set.of(PUT_OBJECT, PUT_OBJECT_TAGS, COPY_OBJECT, DELETE_OBJECT, DELETE_OBJECTS);

  private S3Tools() {}

  static List<ToolDefinition> definitions(SchemaResources schemas) {
    return List.of(
        read(schemas, LIST_BUCKETS, "List S3 buckets",
            "Buckets agents may use on this connection, with their creation dates. Pages with nextCursor.", false),
        read(schemas, GET_BUCKET, "Read a bucket's settings",
            "Region, versioning, default encryption, lifecycle and CORS rules, object lock and public access block of "
                + "one bucket, or the sections you name. A setting the bucket doesn't have, the provider doesn't "
                + "implement or the credentials may not read is reported in its section. Never reads bucket policies "
                + "or ACLs.", true),
        read(schemas, LIST_OBJECTS, "List objects in a bucket",
            "Keys, sizes and modification times under a prefix. With the default delimiter / deeper keys are "
                + "grouped into prefixes, like folders; an empty delimiter lists every key. Pages with nextCursor.",
            false),
        read(schemas, LIST_OBJECT_VERSIONS, "List object versions",
            "Versions and delete markers of the keys under a prefix, newest first for each key: version id, whether "
                + "it is the latest, size, modification time, ETag and storage class. Pages with nextCursor.", true),
        read(schemas, HEAD_OBJECT, "Read an object's metadata",
            "Size, content type, ETag, version, storage class, encryption and user metadata of one object, "
                + "without its content.", false),
        read(schemas, GET_OBJECT_TAGS, "Read an object's tags",
            "The tag set of one object, or of one version of it. Values of tags named like secrets are masked.",
            true),
        read(schemas, READ_OBJECT, "Read an object",
            "Up to maxBytes of one text object (JSON, CSV, logs, configuration) from offset, within the endpoint's "
                + "response size. Use format base64 for one complete bounded binary object.", false),
        // No outputSchema for the changes: the answer may be an approval handle (report 01).
        change(schemas, PUT_OBJECT, "Write an object (needs approval)",
            "Creates or replaces one object with text or base64-encoded bytes. You approve the exact request."),
        change(schemas, PUT_OBJECT_TAGS, "Replace an object's tags (needs approval)",
            "Replaces the whole tag set of one object, or of one version of it, with up to 10 tags; {} removes every "
                + "tag. You approve the exact request."),
        change(schemas, COPY_OBJECT, "Copy an object (needs approval)",
            "Copies one object to a key of a bucket of this connection, replacing what is there. You approve the "
                + "exact request."),
        change(schemas, DELETE_OBJECT, "Delete an object (needs approval)",
            "Deletes one object, or one version of it. You approve the exact request."),
        change(schemas, DELETE_OBJECTS, "Delete several objects (needs approval)",
            "Deletes up to 100 objects of one bucket in one request and reports for each key whether it was deleted "
                + "or failed. To delete one version, use s3_delete_object. You approve the exact request."));
  }

  /** {@code output}: the tool publishes {@code <name>.output.schema.json} as its outputSchema. */
  private static ToolDefinition read(SchemaResources schemas, String name, String title, String description,
      boolean output) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .outputSchema(output ? schemas.load(name + ".output") : null)
        .annotations(Annotations.read())
        .nature(Nature.READ)
        .defaultMode(Mode.READ_ONLY, Mode.READ_ONLY)
        .resultShape(ResultShape.JSON)
        .build();
  }

  private static ToolDefinition change(SchemaResources schemas, String name, String title, String description) {
    return ToolDefinition.builder(name)
        .title(title)
        .description(description)
        .inputSchema(schemas.load(name + ".input"))
        .annotations(Annotations.write(true))
        .nature(Nature.MUTATION)
        .defaultMode(Mode.APPROVAL, Mode.APPROVAL)
        .resultShape(ResultShape.JSON)
        .build();
  }
}
