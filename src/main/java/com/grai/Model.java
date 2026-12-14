package com.grai;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/** Source positions use one-based inclusive lines and zero-based half-open UTF-8 byte ranges. */
final class Model {
    private Model() {}

    record Source(String path, String text, String sha256, boolean test) {}
    record Symbol(String id, String kind, String name, String signature, String file,
                  int startLine, int endLine, int startByte, int endByte, String parent,
                  boolean test, boolean entry, String summary) {}
    record Site(String owner, String target, String name, String op, String resolution,
                int line, int startByte, int endByte, String dispatch, String condition,
                List<String> candidates) {}
    record Relation(String from, String to, String kind) {}
    record Analysis(List<Symbol> symbols, List<Site> sites, List<Relation> relations,
                    List<String> limitations) {}
    record Snapshot(String id, Map<String,String> hashes, Analysis analysis) {}
    @FunctionalInterface interface Reader {
        byte[] read(String file) throws IOException;
    }
    @FunctionalInterface interface Search {
        List<String> find(String query, int limit) throws IOException;
    }
}
