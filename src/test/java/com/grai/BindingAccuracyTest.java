package com.grai;

import com.grai.Model.Analysis;
import com.grai.Model.Site;
import com.grai.Model.Source;
import com.grai.Model.Symbol;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.io.File;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.TypeElement;
import javax.lang.model.util.ElementFilter;
import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Ground truth for call bindings: GRAI analyzes its own sources without a classpath, and a second
 * javac pass with the real test classpath names the declaration each call, construction and
 * method reference binds to. Every project target GRAI labels resolved or inferred must match.
 */
final class BindingAccuracyTest {
    static final double MIN_RECALL = 0.995;
    private static final List<String> ROOTS = List.of("src/main/java", "src/test/java");

    private record Key(String file, int start, int end, String op) {}
    private record Declaration(String file, int start, boolean type) {}
    /** javac's binding: a project declaration with a readable label, or a dependency. */
    private record Binding(Declaration declaration, String label, boolean dependency) {}

    @Test void graiTargetsMatchJavacOnItsOwnSources() throws IOException {
        Path root = Path.of(System.getProperty("user.dir"));
        assumeTrue(ROOTS.stream().allMatch(r -> Files.isDirectory(root.resolve(r))), "GRAI sources are not available");
        var sources = new ArrayList<Source>();
        for (String prefix : ROOTS) {
            try (Stream<Path> files = Files.walk(root.resolve(prefix))) {
                for (Path file : files.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                    String path = root.relativize(file).toString().replace(File.separatorChar, '/');
                    sources.add(new Source(path, Files.readString(file), "", path.startsWith("src/test/")));
                }
            }
        }
        Analysis graph = JavaAnalyzer.analyze(sources, 5);
        Map<Key, Binding> reference = reference(sources);

        Map<String, Symbol> symbols = new HashMap<>();
        for (Symbol s : graph.symbols()) symbols.put(s.id(), s);
        Map<Key, Site> sites = new HashMap<>();
        for (Site site : graph.sites()) {
            if (!QueryGraph.linkable(site)) continue;
            sites.putIfAbsent(new Key(symbols.get(site.owner()).file(), site.startByte(), site.endByte(), site.op()), site);
        }
        Map<String, Integer> counts = new TreeMap<>();
        List<String> wrong = new ArrayList<>();
        List<String> lost = new ArrayList<>();
        int projectCalls = 0, dependencyCalls = 0, dependencyUnresolved = 0;
        for (var entry : reference.entrySet()) {
            Key key = entry.getKey();
            Binding expected = entry.getValue();
            Site site = sites.get(key);
            if (expected.dependency()) {
                dependencyCalls++;
                if (site != null && site.resolution().equals("unresolved")) dependencyUnresolved++;
                if (site != null && site.target() != null) wrong.add(describe(key, site, symbols, expected.label()));
                continue;
            }
            projectCalls++;
            if (site == null) {
                counts.merge("missing", 1, Integer::sum);
            } else if (site.target() == null) {
                counts.merge(site.resolution(), 1, Integer::sum);
                lost.add(describe(key, site, symbols, expected.label()));
            } else if (declared(symbols.get(site.target())).equals(expected.declaration())) {
                counts.merge(site.resolution(), 1, Integer::sum);
            } else {
                wrong.add(describe(key, site, symbols, expected.label()));
            }
        }
        int correct = counts.getOrDefault("resolved", 0) + counts.getOrDefault("inferred", 0);
        double recall = projectCalls == 0 ? 1 : (double) correct / projectCalls;
        var line = new LinkedHashMap<String, Object>();
        line.put("project_calls", projectCalls);
        for (String label : List.of("resolved", "inferred", "ambiguous", "unresolved", "external", "missing")) {
            line.put(label, counts.getOrDefault(label, 0));
        }
        line.put("wrong", wrong.size());
        line.put("recall", Math.round(recall * 10_000) / 10_000.0);
        line.put("dependency_calls", dependencyCalls);
        line.put("dependency_unresolved", dependencyUnresolved);
        System.out.println("binding-accuracy " + new com.google.gson.Gson().toJson(line));
        assertTrue(wrong.isEmpty(), () -> "Wrong targets:\n" + String.join("\n", wrong.subList(0, Math.min(10, wrong.size()))));
        assertEquals(0, counts.getOrDefault("missing", 0), "Reference calls without a GRAI site");
        assertTrue(recall >= MIN_RECALL, () -> "Project call recall " + recall + " is below " + MIN_RECALL + ":\n"
                + String.join("\n", lost.subList(0, Math.min(10, lost.size()))));
    }

    private static String describe(Key key, Site site, Map<String, Symbol> symbols, String expected) {
        Symbol target = symbols.get(site.target());
        return key.file() + ":" + site.line() + " " + key.op() + " grai=" + (target == null ? site.resolution() : target.signature())
                + " javac=" + expected;
    }

    private static Declaration declared(Symbol s) {
        return new Declaration(s.file(), s.startByte(), s.kind().equals("type"));
    }

    /** Compile the same inputs with the dependency jars, so only the sources define GRAI's classes. */
    private static Map<Key, Binding> reference(List<Source> sources) throws IOException {
        var compiler = ToolProvider.getSystemJavaCompiler();
        assumeTrue(compiler != null, "A full JDK is required");
        String path = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path", ""));
        var jars = Stream.of(path.split(File.pathSeparator)).filter(entry -> entry.endsWith(".jar"))
                .map(Path::of).filter(Files::isRegularFile).toList();
        int[] errors = {0};
        try (var files = compiler.getStandardFileManager(d -> {}, Locale.ROOT, StandardCharsets.UTF_8)) {
            files.setLocationFromPaths(StandardLocation.CLASS_PATH, jars);
            files.setLocationFromPaths(StandardLocation.SOURCE_PATH, List.of());
            files.setLocationFromPaths(StandardLocation.ANNOTATION_PROCESSOR_PATH, List.of());
            var inputs = sources.stream().map(s -> new JavaCompilerSession.Input(s.path(), s.text())).toList();
            var task = (JavacTask) compiler.getTask(Writer.nullWriter(), files, d -> {
                if (d.getKind() == Diagnostic.Kind.ERROR) errors[0]++;
            }, List.of("-proc:none", "-implicit:none", "-Xlint:none", "-Xmaxerrs", "0"), null, inputs);
            var units = task.parse();
            task.analyze();
            assertEquals(0, errors[0], "Reference compilation failed; check the test classpath.");
            var trees = Trees.instance(task);
            var texts = new HashMap<String, Source>();
            for (Source s : sources) texts.put(s.path(), s);
            var offsets = new HashMap<String, JavaOffsets>();
            var result = new LinkedHashMap<Key, Binding>();
            for (var unit : units) {
                new Reference(trees, unit, texts, offsets, result).scan(unit, null);
            }
            return result;
        }
    }

    private static String path(JavaFileObject file) {
        return file.toUri().getPath().substring(1);
    }

    /** Collects the same sites as JavaScan: explicit invocations, constructions and method references. */
    private static final class Reference extends TreePathScanner<Void, Void> {
        private final Trees trees;
        private final CompilationUnitTree unit;
        private final Map<String, Source> sources;
        private final Map<String, JavaOffsets> offsets;
        private final Map<Key, Binding> out;
        private final SourcePositions positions;
        private final String file;

        Reference(Trees trees, CompilationUnitTree unit, Map<String, Source> sources, Map<String, JavaOffsets> offsets,
                  Map<Key, Binding> out) {
            this.trees = trees;
            this.unit = unit;
            this.sources = sources;
            this.offsets = offsets;
            this.out = out;
            this.positions = trees.getSourcePositions();
            this.file = path(unit.getSourceFile());
        }

        private boolean explicit(Tree tree) {
            long lo = positions.getStartPosition(unit, tree), hi = positions.getEndPosition(unit, tree);
            return lo >= 0 && hi > lo && hi <= sources.get(file).text().length();
        }

        private JavaOffsets offsets(String path) {
            return offsets.computeIfAbsent(path, p -> new JavaOffsets(sources.get(p).text()));
        }

        @Override public Void visitClass(ClassTree node, Void unused) {
            return explicit(node) ? super.visitClass(node, unused) : null;
        }

        @Override public Void visitMethod(MethodTree node, Void unused) {
            return explicit(node) ? super.visitMethod(node, unused) : null;
        }

        @Override public Void visitMethodInvocation(MethodInvocationTree node, Void unused) {
            if (!explicit(node)) return null;
            String name = switch (node.getMethodSelect()) {
                case IdentifierTree id -> id.getName().toString();
                case MemberSelectTree select -> select.getIdentifier().toString();
                default -> "";
            };
            if (!name.isEmpty()) record(node, name.equals("this") || name.equals("super") ? "CONSTRUCT" : "CALL");
            return super.visitMethodInvocation(node, unused);
        }

        @Override public Void visitNewClass(NewClassTree node, Void unused) {
            if (explicit(node)) record(node, "CONSTRUCT");
            return super.visitNewClass(node, unused);
        }

        @Override public Void visitMemberReference(MemberReferenceTree node, Void unused) {
            if (explicit(node)) record(node, "REFERENCE");
            return super.visitMemberReference(node, unused);
        }

        private void record(Tree node, String op) {
            Element target = trees.getElement(getCurrentPath());
            if (target == null) return;
            var at = offsets(file);
            var key = new Key(file, at.at((int) positions.getStartPosition(unit, node)),
                    at.at((int) positions.getEndPosition(unit, node)), op);
            Declaration declaration = declaration(target);
            if (declaration != null) {
                out.putIfAbsent(key, new Binding(declaration, label(target), false));
            } else if (!inSource(target)) {
                out.putIfAbsent(key, new Binding(null, label(target), true));
            }
            // Other synthetic members of project types, such as enum values(), are not compared.
        }

        private boolean inSource(Element element) {
            for (Element e = element; e != null; e = e.getEnclosingElement()) {
                if (e instanceof TypeElement type && trees.getPath(type) != null) return true;
            }
            return false;
        }

        private Declaration declaration(Element element) {
            TreePath path = trees.getPath(element);
            if (path != null) {
                var owner = path.getCompilationUnit();
                long lo = positions.getStartPosition(owner, path.getLeaf());
                long hi = positions.getEndPosition(owner, path.getLeaf());
                String where = path(owner.getSourceFile());
                if (lo >= 0 && hi > lo && sources.containsKey(where)) {
                    return new Declaration(where, offsets(where).at((int) lo), element instanceof TypeElement);
                }
            }
            // An implicit constructor belongs to its class, and an implicit record accessor to its component.
            if (element.getKind() == ElementKind.CONSTRUCTOR) return declaration(element.getEnclosingElement());
            if (element.getKind() == ElementKind.METHOD && element.getEnclosingElement().getKind() == ElementKind.RECORD) {
                for (var field : ElementFilter.fieldsIn(element.getEnclosingElement().getEnclosedElements())) {
                    if (!field.getSimpleName().equals(element.getSimpleName())) continue;
                    Declaration component = declaration(field);
                    return component == null ? null : new Declaration(component.file(), component.start(), false);
                }
            }
            return null;
        }

        private static String label(Element element) {
            Element owner = element instanceof TypeElement ? element : element.getEnclosingElement();
            String type = owner instanceof TypeElement t ? t.getQualifiedName().toString() : String.valueOf(owner);
            return element instanceof TypeElement ? type : type + "#" + element;
        }
    }
}
