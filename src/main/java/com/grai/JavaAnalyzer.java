package com.grai;

import com.grai.JavaCompilerSession.Input;
import com.grai.Model.Analysis;
import com.grai.Model.Source;
import com.grai.Model.Symbol;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticListener;
import javax.tools.JavaFileObject;

/** In-memory syntax indexing followed by optional attribution against the same source bytes. */
final class JavaAnalyzer {
    private static final long GIB = 1L << 30;

    private JavaAnalyzer() {}

    // javac keeps every attributed tree live. Size the whole pass against the shared
    // worker heap, not the number of parser threads or available RAM on the host.
    static boolean fitsAttributionBudget(int files, long chars, long heapBytes) {
        if (heapBytes >= 8 * GIB) return files <= 12_000 && chars <= 80_000_000L;
        if (heapBytes >= 4 * GIB) return files <= 6_000 && chars <= 44_000_000L;
        return files <= 3_000 && chars <= Math.min(20_000_000L, heapBytes / 64);
    }

    static Analysis analyze(List<Source> files, int threads) throws IOException {
        if (threads < 1 || threads > 32) throw new IllegalArgumentException("Expected 1 to 32 Java workers.");
        if (files.isEmpty()) return new Analysis(List.of(), List.of(), List.of(), List.of());
        var sources = files.stream().sorted(Comparator.comparing(Source::path)).toList();
        var workers = Math.min(sources.size(), threads);
        var jobs = new ArrayList<Callable<JavaFacts>>();
        for (int i = 0; i < workers; i++) {
            int start = i;
            jobs.add(() -> {
                var result = new JavaFacts();
                try (var compiler = new JavaCompilerSession()) {
                    // Reuse a compiler context for a small batch, but retain per-file fallback
                    // so malformed input cannot cause unrelated files to disappear.
                    for (int j = start; j < sources.size();) {
                        if (Thread.interrupted()) throw new InterruptedException();
                        var batch = new ArrayList<Source>();
                        int chars = 0;
                        while (j < sources.size() && batch.size() < 32 && chars < 512 * 1024) {
                            var source = sources.get(j);
                            batch.add(source);
                            chars += source.text().length();
                            j += workers;
                        }
                        try {
                            result.merge(scan(compiler, batch, false));
                        } catch (RuntimeException | AssertionError | StackOverflowError invalid) {
                            for (var source : batch) {
                                try {
                                    result.merge(scan(compiler, List.of(source), false));
                                } catch (RuntimeException | AssertionError | StackOverflowError unparseable) {
                                    result.limitations.add("syntax_scan_incomplete");
                                }
                            }
                        }
                    }
                }
                return result;
            });
        }
        var syntax = new JavaFacts();
        try (var pool = Executors.newFixedThreadPool(workers)) {
            for (var f : pool.invokeAll(jobs)) syntax.merge(f.get());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Java analysis interrupted.");
        } catch (ExecutionException e) {
            // Keep the class of a runtime failure or an error such as heap exhaustion.
            if (e.getCause() instanceof RuntimeException failure) throw failure;
            if (e.getCause() instanceof Error failure) throw failure;
            throw new IOException("Could not start a Java syntax worker.");
        }

        // A single javac context cannot safely choose between duplicate qualified declarations
        // across modules. Retain both source maps and offer candidates instead of picking one.
        var duplicateFiles = new HashSet<String>();
        var owners = new HashMap<String, String>();
        for (Symbol s : syntax.symbols) {
            if (!s.kind().equals("type")) continue;
            String first = owners.putIfAbsent(s.signature(), s.file());
            if (first != null) {
                duplicateFiles.add(first);
                duplicateFiles.add(s.file());
            }
        }
        var excluded = new HashSet<>(duplicateFiles);
        if (!duplicateFiles.isEmpty()) syntax.limitations.add("duplicate_type_declarations");
        for (Source source : sources) {
            if (source.path().equals("module-info.java") || source.path().endsWith("/module-info.java")) {
                excluded.add(source.path());
                syntax.limitations.add("module_boundaries_not_verified");
            }
        }
        var eligible = sources.stream().filter(s -> !excluded.contains(s.path())).toList();
        if (eligible.isEmpty()) return syntax.finish();
        // Preserve syntax navigation instead of attributing arbitrary partial batches.
        long chars = eligible.stream().mapToLong(s -> s.text().length()).sum();
        if (!fitsAttributionBudget(eligible.size(), chars, Runtime.getRuntime().maxMemory())) {
            syntax.limitations.add("syntax_only_semantic_memory_limit");
            return syntax.finish();
        }
        try (var compiler = new JavaCompilerSession()) {
            JavaFacts linked = scan(compiler, eligible, true);
            linked.limitations.addAll(syntax.limitations);
            linked.includeSyntax(syntax, excluded);
            return linked.finish();
        } catch (RuntimeException | AssertionError | StackOverflowError invalid) {
            syntax.limitations.add("syntax_only_compiler_failure");
            return syntax.finish();
        }
    }

    private static JavaFacts scan(JavaCompilerSession compiler, List<Source> files, boolean semantic)
            throws IOException {
        var facts = new JavaFacts();
        Map<String, Source> sources = new HashMap<>();
        var inputs = new ArrayList<Input>(files.size());
        for (var source : files) {
            sources.put(source.path(), source);
            inputs.add(new Input(source.path(), source.text()));
        }
        var errors = new Problems();
        var task = compiler.task(inputs, errors);
        var units = task.parse();
        int parseErrors = errors.count;
        if (parseErrors > 0) facts.limitations.add("java_parse_errors");
        if (semantic) {
            task.analyze();
            if (errors.count > parseErrors) facts.limitations.add("java_attribution_errors");
        }
        var trees = Trees.instance(task);
        for (var unit : units) {
            var source = sources.get(path(unit.getSourceFile()));
            var scanner = new JavaScan(task, trees, unit, source, facts, semantic, errors);
            scanner.scan(unit, null);
        }
        if (semantic) facts.overrides(task.getElements(), task.getTypes());
        return facts;
    }

    private static String path(JavaFileObject file) {
        return file.toUri().getPath().substring(1);
    }

    /** Keep positions only. Never store diagnostic messages or their embedded source lines. */
    static final class Problems implements DiagnosticListener<JavaFileObject> {
        private final Map<String, NavigableSet<Integer>> errors = new HashMap<>();
        private final Set<String> fileErrors = new HashSet<>();
        private int count;
        private boolean unlocated;

        @Override public void report(Diagnostic<? extends JavaFileObject> diagnostic) {
            if (diagnostic.getKind() != Diagnostic.Kind.ERROR) return;
            count++;
            if (diagnostic.getSource() == null) {
                // Retain the phase limitation and check individual attributed trees.
                unlocated = true;
                return;
            }
            String file = path(diagnostic.getSource());
            long position = diagnostic.getPosition();
            if (position < 0 || position > Integer.MAX_VALUE) fileErrors.add(file);
            else errors.computeIfAbsent(file, ignored -> new TreeSet<>()).add((int) position);
        }

        boolean hasUnlocatedError() { return unlocated; }

        boolean at(String path, int start, int end) {
            if (fileErrors.contains(path)) return true;
            var positions = errors.get(path);
            if (positions == null) return false;
            Integer next = positions.ceiling(start);
            return next != null && next < end;
        }
    }
}
