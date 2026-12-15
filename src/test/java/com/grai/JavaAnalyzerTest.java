package com.grai;

import com.grai.Model.Analysis;
import com.grai.Model.Site;
import com.grai.Model.Source;
import com.grai.Model.Symbol;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import javax.tools.Diagnostic;
import javax.tools.JavaFileObject;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class JavaAnalyzerTest {
    private static Source input(String path, String text) {
        return new Source(path, text, "", path.endsWith("Test.java"));
    }
    private static Analysis run(Source... files) throws IOException {
        return JavaAnalyzer.analyze(List.of(files), 5);
    }
    private static Symbol named(Analysis graph, String signature) {
        return graph.symbols().stream().filter(s -> signature.equals(s.signature())).findFirst()
                .orElseThrow(() -> new AssertionError("Missing " + signature + " from " + graph));
    }

    @Test void attributionBudgetUsesOneHeapForAllParsers() {
        long gib = 1L << 30;
        assertTrue(JavaAnalyzer.fitsAttributionBudget(3_000, 20_000_000, 2 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(3_000, 20_000_001, 2 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(3_001, 1_000_000, 2 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(1, gib / 64 + 1, gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(2_950, 31_000_000, 4 * gib - 1));
        assertTrue(JavaAnalyzer.fitsAttributionBudget(2_950, 31_000_000, 4 * gib));
        assertTrue(JavaAnalyzer.fitsAttributionBudget(6_000, 44_000_000, 4 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(6_000, 44_000_001, 4 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(6_001, 1_000_000, 4 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(9_500, 50_000_000, 8 * gib - 1));
        assertTrue(JavaAnalyzer.fitsAttributionBudget(12_000, 80_000_000, 8 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(12_000, 80_000_001, 8 * gib));
        assertFalse(JavaAnalyzer.fitsAttributionBudget(12_001, 1_000_000, 16 * gib));
    }

    @Test void overloadChangesRebindUntouchedFiles() throws IOException {
        var caller = input("module/src/p/Caller.java", "package p; class Caller { void run(){ Api.f(\"x\"); } }");
        var before = run(caller, input("Api.java", "package p; class Api { static void f(Object v) {} }"));
        var after = run(caller, input("Api.java", "package p; class Api { static void f(Object v) {} static void f(String v) {} }"));
        assertEquals(named(before, "p.Api#f(java.lang.Object)").id(), call(before, "f").target());
        assertEquals(named(after, "p.Api#f(java.lang.String)").id(), call(after, "f").target());
        assertEquals("resolved", call(after, "f").resolution());
        assertEquals("static", call(after, "f").dispatch());
        assertEquals(named(before, "p.Caller#run()").id(), named(after, "p.Caller#run()").id());
    }

    private static Site call(Analysis graph, String name) {
        return graph.sites().stream().filter(s -> s.op().equals("CALL") && name.equals(s.name()))
                .findFirst().orElseThrow(() -> new AssertionError("Missing call to " + name + " from " + graph));
    }

    private record Problem(JavaFileObject source, long position, Diagnostic.Kind kind) implements Diagnostic<JavaFileObject> {
        public Kind getKind() { return kind; }
        public JavaFileObject getSource() { return source; }
        public long getPosition() { return position; }
        public long getStartPosition() { return position; }
        public long getEndPosition() { return position; }
        public long getLineNumber() { return NOPOS; }
        public long getColumnNumber() { return NOPOS; }
        public String getCode() { return ""; }
        public String getMessage(Locale locale) { throw new AssertionError("Do not retain diagnostic text"); }
    }

    @Test void diagnosticsRespectFileAndHalfOpenSiteBoundaries() {
        var problems = new JavaAnalyzer.Problems();
        var a = new JavaCompilerSession.Input("a/X.java", "class X {}");
        var b = new JavaCompilerSession.Input("b/X.java", "class X {}");
        problems.report(new Problem(null, Diagnostic.NOPOS, Diagnostic.Kind.WARNING));
        assertFalse(problems.hasUnlocatedError());
        problems.report(new Problem(a, Diagnostic.NOPOS, Diagnostic.Kind.ERROR));
        assertTrue(problems.at("a/X.java", 0, 3));
        assertFalse(problems.at("b/X.java", 0, 3));
        problems.report(new Problem(b, 5, Diagnostic.Kind.ERROR));
        assertFalse(problems.at("b/X.java", 0, 5));
        assertTrue(problems.at("b/X.java", 5, 7));
        assertFalse(problems.at("b/X.java", 6, 9));
    }

    @Test void aParseErrorAloneDoesNotReportAttributionFailure() throws IOException {
        var graph = run(input("Bad.java", "class Bad {} }"),
                input("Good.java", "class Good { void run() { ok(); } void ok() {} }"));
        assertTrue(graph.limitations().contains("java_parse_errors"));
        assertFalse(graph.limitations().contains("java_attribution_errors"));
        assertEquals("resolved", call(graph, "ok").resolution());
    }

    @Test void unlocatedCompilerErrorPreservesHealthyCallsAndRejectsErroneousTypes() throws IOException {
        var source = input("Use.java", """
                class Use {
                    void healthy() {}
                    Missing broken() { return null; }
                    void run() { healthy(); broken(); }
                }
                """);
        var problems = new JavaAnalyzer.Problems();
        try (var compiler = new JavaCompilerSession()) {
            var task = compiler.task(List.of(new JavaCompilerSession.Input(source.path(), source.text())), problems);
            var unit = task.parse().iterator().next();
            task.analyze();
            problems.report(new Problem(null, Diagnostic.NOPOS, Diagnostic.Kind.ERROR));
            var facts = new JavaFacts();
            new JavaScan(task, Trees.instance(task), unit, source, facts, true, problems).scan(unit, null);
            var graph = facts.finish();
            assertEquals("resolved", call(graph, "healthy").resolution());
            assertEquals(named(graph, "Use#healthy()").id(), call(graph, "healthy").target());
            assertEquals("unresolved", call(graph, "broken").resolution());
            assertNull(call(graph, "broken").target());
        }
    }

    @Test void unicodeRangesHierarchyAndDistinctUses() throws IOException {
        String text = "package p;\r\nclass Pay implements Job {\r\n"
                + "  public void pay() {} void run(Job x){ String s=\"🍊\"; if (x!=null) x.pay(); pay(); "
                + "Runnable r = this::pay; Runnable l = () -> pay(); }\r\n}\r\n";
        var graph = run(input("src with spaces/Pay.java",text),input("src/Job.java","package p; interface Job { void pay(); }"));
        assertTrue(graph.limitations().isEmpty(), graph.toString());
        var ref = graph.sites().stream().filter(s -> s.op().equals("REFERENCE")).findFirst().orElseThrow();
        assertEquals(named(graph, "p.Pay#pay()").id(), ref.target());
        assertEquals(3, ref.line());
        assertEquals("this::pay", slice(text, ref.startByte(), ref.endByte()));
        var iface = call(graph, "pay");
        assertEquals("x.pay()", slice(text, iface.startByte(), iface.endByte()));
        assertEquals("if branch", iface.condition());
        assertEquals("interface", iface.dispatch());
        assertEquals(named(graph, "p.Job#pay()").id(), iface.target());
        // A lambda cannot be described or called by name, so the enclosing
        // method owns its calls. Their condition records the deferral.
        var calls = graph.sites().stream().filter(s -> s.op().equals("CALL")).toList();
        String run = named(graph, "p.Pay#run(p.Job)").id();
        assertEquals(List.of(run, run, run), calls.stream().map(Site::owner).toList());
        assertEquals(run, ref.owner());
        var deferred = calls.stream().filter(s -> s.condition().equals("lambda body")).toList();
        assertEquals(1, deferred.size());
        assertEquals("pay()", slice(text, deferred.getFirst().startByte(), deferred.getFirst().endByte()));
        assertTrue(graph.relations().contains(new Model.Relation(named(graph,"p.Pay#pay()").id(),
                named(graph,"p.Job#pay()").id(),"OVERRIDES")));
        assertTrue(graph.relations().contains(new Model.Relation(named(graph,"p.Pay").id(),
                named(graph,"p.Job").id(),"IMPLEMENTS")));
    }

    private static String slice(String text, int start, int end) {
        return new String(text.getBytes(StandardCharsets.UTF_8), start, end - start, StandardCharsets.UTF_8);
    }

    @Test void ambiguousOverloadKeepsCandidatesAndUnknownCalls() throws IOException {
        var graph = run(input("Use.java","""
                class Use {
                    void f(java.util.Date a) {}
                    void f(java.time.LocalDate a) {}
                    void f(java.sql.Date a) {}
                    void run() { f(null); missing(); }
                }
                """));
        assertEquals("ambiguous",call(graph, "f").resolution(), graph.toString());
        assertEquals(3,call(graph,"f").candidates().size());
        assertNull(call(graph, "f").target());
        assertEquals("unresolved",call(graph, "missing").resolution());
        assertFalse(graph.limitations().isEmpty());
    }

    @Test void constructorsFieldsInitializersAndEntryPoints() throws IOException {
        var graph = run(input("X.java", """
                class X {
                    static final int MAX = 10;
                    int counter = init();
                    static { init(); }
                    static int init() {return MAX;}
                    public static void main(String[] args) { var x = new X(); x.counter++; }
                }
                """));
        var main = named(graph,"X#main(java.lang.String[])");
        assertTrue(main.entry());
        assertTrue(graph.sites().stream().anyMatch(s -> s.op().equals("CONSTRUCT")
                && s.owner().equals(main.id()) && named(graph,"X").id().equals(s.target())));
        assertEquals("constant",named(graph,"X#MAX").kind());
        assertEquals(2, graph.sites().stream().filter(s -> s.op().equals("CALL") && s.name().equals("init")).count());
        assertEquals(2, graph.sites().stream().filter(s -> s.name().equals("counter")).count());
    }

    @Test void frameworkMarkersDistinguishRestEndpointsFromClientCallsWithoutAClasspath() throws IOException {
        var graph = run(input("Api.java", """
                import jakarta.ws.rs.*;
                import retrofit2.http.GET;
                import javax.ws.rs.DELETE;
                import net.jqwik.api.Property;
                interface Api {
                    @POST void create();
                    @DELETE void remove();
                    @jakarta.ws.rs.GET void read();
                    @MessageMapping("NEVER_PRINT") void receive();
                    @QueryMapping void query();
                    @GET("NEVER_PRINT") void request();
                    @retrofit2.http.POST("NEVER_PRINT") void send();
                    @Property void check();
                    @other.Property void property();
                }
                """));
        for (String method : List.of("create", "remove", "read", "receive", "query", "check")) {
            assertTrue(named(graph, "Api#" + method + "()").entry(), method);
        }
        for (String method : List.of("request", "send", "property")) {
            assertFalse(named(graph, "Api#" + method + "()").entry(), method);
        }
        assertTrue(named(graph, "Api#check()").test());
        assertFalse(named(graph, "Api#property()").test());
        assertFalse(graph.toString().contains("NEVER_PRINT"));
    }

    @Test void noToolClasspathOrLiteralLeaks() throws IOException {
        var graph = run(input("Broken.java", """
                import com.grai.Worker;
                class Broken {
                    void run() throws Exception { Worker.main(null); String token = "NEVER_PRINT_123"; }
                }
                """));
        assertFalse(graph.toString().contains("NEVER_PRINT"));
        assertEquals("unresolved",call(graph, "main").resolution());
        assertTrue(graph.limitations().contains("java_attribution_errors"));
    }

    @Test void typeAnnotationsDoNotLeakIntoSignaturesOrSummaries() throws IOException {
        var graph = run(input("Demo.java","""
                import java.lang.annotation.*;
                @Target(ElementType.TYPE_USE) @interface Info { String value(); }
                class Demo {
                    void buy(@Info("NEVER_PRINT") String order) {
                        if (order == null) return;
                        addOrder(order);
                    }
                    void addOrder(String order) {}
                    void update(String @Info("NEVER_PRINT") [] values) {}
                }
                """));
        assertFalse(graph.toString().contains("NEVER_PRINT"));
        assertTrue(named(graph,"Demo#buy(java.lang.String)").summary().contains("order is null"));
        assertTrue(named(graph,"Demo#buy(java.lang.String)").summary().contains("addOrder"));
        assertNotNull(named(graph,"Demo#update(java.lang.String[])"));
    }

    @Test void syntheticOwnersRemainStableAcrossWhitespaceChanges() throws IOException {
        String body = """
                class Demo {
                    static { init(); }
                    static void init() {}
                    void run() {
                        Runnable a = () -> init();
                        Runnable b = new Runnable() { public void run() { init(); } };
                    }
                }
                """;
        var left = run(input("Demo.java",body));
        var right = run(input("Demo.java","\n\n"+body));
        assertEquals(left.symbols().stream().map(Symbol::id).toList(),
                right.symbols().stream().map(Symbol::id).toList());
        assertEquals(3, left.sites().stream().filter(s -> s.name().equals("init")).map(Site::owner).distinct().count());
    }

    @Test void syntaxFallbackUsesVisibleReceiversAndDoesNotInventAnExactTarget() throws IOException {
        String basket = """
                class Basket {
                    Shop manager;
                    void byField() { manager.add(); }
                    void byParam(Delivery manager) { manager.add(); this.manager.add(); }
                    void byLocal() { var manager = new Delivery(); manager.add(); }
                }
                """;
        var graph = run(input("a/Basket.java", basket), input("b/Basket.java", basket),
                input("Shop.java", "class Shop { void add() {} }"),
                input("Delivery.java", "class Delivery { void add() {} }"));
        var shop = named(graph,"Shop#add()").id();
        var delivery = named(graph,"Delivery#add()").id();
        var sites = graph.sites().stream().filter(s -> s.op().equals("CALL")).toList();
        assertTrue(sites.stream().allMatch(s -> s.resolution().equals("inferred")), graph.toString());
        assertEquals(List.of(shop,delivery,shop,delivery,shop,delivery,shop,delivery),
                sites.stream().map(Site::target).toList());
    }

    @Test void syntheticRecordAccessorIsAnchoredAndDoesNotHideAnExplicitMethod() throws IOException {
        String text = """
                interface Named { String name(); }
                record Item(String name, int count) implements Named {
                    static final int MAX = 3;
                    public int count() { return Math.min(count, MAX); }
                    public String name(String prefix) { return prefix + name; }
                }
                """;
        var graph = run(input("Item.java", text), input("Cart.java", """
                class Cart {
                    String label(Item item) { return item.name() + item.count(); }
                    java.util.function.Function<Item, String> get = Item::name;
                }
                """));
        assertTrue(graph.limitations().isEmpty(), graph.toString());
        var implicit = named(graph, "Item#name()");
        assertTrue(implicit.summary().contains("Synthetic record accessor"));
        assertEquals("String name", slice(text, implicit.startByte(), implicit.endByte()));
        assertEquals(implicit.id(), call(graph, "name").target());
        assertEquals("inferred", call(graph, "name").resolution());
        assertTrue(graph.sites().stream().anyMatch(s -> s.op().equals("REFERENCE")
                && implicit.id().equals(s.target()) && s.resolution().equals("inferred")));
        assertTrue(graph.relations().contains(new Model.Relation(implicit.id(), named(graph,"Named#name()").id(), "OVERRIDES")));
        assertTrue(graph.sites().stream().anyMatch(s -> s.op().equals("READ")
                && named(graph, "Item#name").id().equals(s.target())));
        var explicit = named(graph, "Item#count()");
        assertEquals(1, graph.symbols().stream().filter(s -> s.signature().equals("Item#count()")).count());
        assertTrue(slice(text, explicit.startByte(), explicit.endByte()).startsWith("public int count()"));
        assertEquals("resolved", call(graph, "count").resolution());
        assertEquals(explicit.id(), call(graph, "count").target());
        assertFalse(graph.symbols().stream().anyMatch(s -> s.signature().equals("Item#MAX()")));
    }

    @Test void missingDependencyDoesNotSuppressRecordAccessorOrInventUnrelatedCalls() throws IOException {
        var graph = run(input("Data.java", "record Data(Missing value) {}"),
                input("Use.java", """
                        class Use {
                            void run(Data data, Missing other) {
                                data.value(); other.value();
                            }
                        }
                        """));
        assertTrue(graph.limitations().contains("java_attribution_errors"));
        var calls = graph.sites().stream().filter(s -> s.op().equals("CALL")).toList();
        assertEquals(2, calls.size());
        assertEquals(named(graph,"Data#value()").id(), calls.getFirst().target());
        assertEquals("inferred", calls.getFirst().resolution());
        assertEquals("unresolved", calls.getLast().resolution());
        assertNull(calls.getLast().target());
    }

    @Test void multipleModulesAndDamagedFileAreDeterministicAcrossWorkers() throws IOException {
        String shared = "package q; class X { void f(){} void run(){ f(); } }";
        var sources = List.of(input("a/X.java",shared), input("b/X.java",shared),
                input("Broken.java","class Broken { void run(){ invalid(; } }"),
                input("SomeTest.java","class SomeTest { @Test void sample(){} }"),
                input("More.java","class More { class Nested { void method(){} } }"));
        var graph = JavaAnalyzer.analyze(sources, 5);
        assertEquals(graph, JavaAnalyzer.analyze(sources.reversed(), 1));
        assertEquals(2,graph.symbols().stream().filter(s -> s.signature().equals("q.X#f()")).map(Symbol::id).distinct().count());
        assertTrue(graph.limitations().contains("duplicate_type_declarations"));
        assertTrue(graph.limitations().contains("java_parse_errors"));
        assertTrue(named(graph,"SomeTest#sample()").test());
        assertTrue(named(graph,"More.Nested#method()").startByte()>0);
        assertEquals("inferred",call(graph,"f").resolution());
    }

    @Test void attributedSymbolsCarryTheirSyntaxSignature() throws IOException {
        String text = """
                package p;
                import java.util.List;
                import java.util.Map;
                class A {
                    <K, V> void take(List<String> xs, Map.Entry<K, V> e) { Runnable r = () -> take(xs, e); }
                    void plain(int x) {}
                }
                """;
        var graph = run(input("A.java", text));
        assertTrue(graph.limitations().stream().noneMatch(l -> l.startsWith("syntax_only_")));
        var take = named(graph, "p.A#take(java.util.List,java.util.Map.Entry)");
        assertEquals("p.A#take(List,Map.Entry)", take.syntax());
        // Nested declarations extend the spelling of their parent.
        var lambda = named(graph, take.signature() + "#<lambda>@1");
        assertEquals("p.A#take(List,Map.Entry)#<lambda>@1", lambda.syntax());
        assertNull(named(graph, "p.A#plain(int)").syntax());
        assertNull(named(graph, "p.A").syntax());
        // Files left to the syntax scan already use that spelling and record nothing.
        var duplicate = run(input("a/A.java", text), input("b/A.java", text));
        assertTrue(duplicate.limitations().contains("duplicate_type_declarations"));
        assertTrue(duplicate.symbols().stream().allMatch(s -> s.syntax() == null));
        named(duplicate, "p.A#take(List,Map.Entry)#<lambda>@1");
    }
}
