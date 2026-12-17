package com.gaterook.plugin.protocol;

import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.core.util.JsonRecyclerPools;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The JSON both processes speak: tree model only (no data binding, so the native core needs no metadata for it) and
 * no recycled parser or generator buffers — a buffer that once held a secret is never handed to the next message.
 */
public final class GppJson {

  /**
   * Most tokens one frame may hold. The frame's 8 MB alone allowed millions of tiny values, a tree of about 250 MB
   * from one message of the other process. Two million keep such a tree under about 90 MB and still pass an answer
   * of several MB of small cells (Max response size goes up to 10 MB).
   */
  public static final long MAX_TOKENS = 2_000_000;

  /** Parsers and generators with buffers of their own, dropped after use. */
  public static final JsonFactory FACTORY = JsonFactory.builder()
      .recyclerPool(JsonRecyclerPools.nonRecyclingPool())
      .streamReadConstraints(StreamReadConstraints.builder().maxTokenCount(MAX_TOKENS).build())
      .build();

  /**
   * Reads and writes trees; never binds a class. Values are read out of a frame one member at a time, so what follows
   * a value in the same frame is not "trailing" here.
   */
  public static final JsonMapper MAPPER = JsonMapper.builder(FACTORY)
      .disable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
      .build();

  public static final JsonNodeFactory NODES = JsonNodeFactory.instance;

  private GppJson() {}

  public static ObjectNode object() {
    return NODES.objectNode();
  }
}
