package com.grai;

import com.grai.Model.Analysis;
import com.grai.Model.Relation;
import com.grai.Model.Site;
import com.grai.Model.Symbol;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import javax.lang.model.element.Element;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeKind;
import javax.lang.model.util.ElementFilter;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/** Resolves sites after every compilation unit has registered its declarations. */
final class JavaFacts {
    final List<Symbol> symbols = new ArrayList<>();
    final List<Pending> pending = new ArrayList<>();
    final Set<String> limitations = new TreeSet<>();
    final Map<Element, Symbol> declarations = new IdentityHashMap<>();
    final Map<String, Integer> parameters = new HashMap<>();
    final Set<String> varargs = new HashSet<>();
    final Set<ExecutableElement> syntheticAccessors = new HashSet<>();
    final Set<Relation> relations = new HashSet<>();
    /** Member lists and supertype completeness per lookup scope, shared by every unit of one pass. */
    final Map<TypeElement, List<ExecutableElement>> members = new IdentityHashMap<>();
    final Map<TypeElement, Boolean> complete = new IdentityHashMap<>();
    /** Project types that declare a constructor, built on first use by the name fallback. */
    private Set<String> constructors;

    /** A null overloads list means javac's binding is certain. Otherwise it lists javac's choice and every
     * competitor an erroneous argument or parameter type could hide; partial means a supertype is missing. */
    record Pending(Symbol owner, String name, String qualifier, int arity, String op, int line,
                   int start, int end, String dispatch, String condition, Element target, boolean error,
                   List<ExecutableElement> overloads, boolean partial) {}

    void merge(JavaFacts syntax) {
        symbols.addAll(syntax.symbols);
        pending.addAll(syntax.pending);
        limitations.addAll(syntax.limitations);
        parameters.putAll(syntax.parameters);
        varargs.addAll(syntax.varargs);
    }

    void includeSyntax(JavaFacts syntax, Set<String> files) {
        for (Symbol s : syntax.symbols) {
            if (!files.contains(s.file())) continue;
            symbols.add(s);
            var count = syntax.parameters.get(s.id());
            if (count != null) parameters.put(s.id(), count);
            if (syntax.varargs.contains(s.id())) varargs.add(s.id());
        }
        for (var p : syntax.pending) if (files.contains(p.owner.file())) pending.add(p);
    }

    void overrides(Elements elements, Types types) {
        for (var declaration : declarations.entrySet()) {
            if (!(declaration.getKey() instanceof TypeElement type)) continue;
            var methods = ElementFilter.methodsIn(type.getEnclosedElements());
            var seen = new HashSet<TypeElement>();
            var queue = new ArrayDeque<TypeElement>();
            queue.add(type);
            seen.add(type);
            while (!queue.isEmpty()) {
                var current = queue.remove();
                for (var superType : types.directSupertypes(current.asType())) {
                    if (superType.getKind() != TypeKind.DECLARED) continue;
                    if (!(types.asElement(superType) instanceof TypeElement parent)) continue;
                    Symbol target = declarations.get(parent);
                    if (target == null) continue;
                    if (current == type) {
                        boolean implementsInterface = parent.getKind().isInterface() && !type.getKind().isInterface();
                        relations.add(new Relation(declaration.getValue().id(), target.id(),
                                implementsInterface ? "IMPLEMENTS" : "EXTENDS"));
                    }
                    if (!seen.add(parent)) continue;
                    queue.add(parent);
                    for (var base : ElementFilter.methodsIn(parent.getEnclosedElements())) {
                        var overridden = declarations.get(base);
                        if (overridden == null) continue;
                        for (var method : methods) {
                            Symbol child = declarations.get(method);
                            if (child != null && base.getSimpleName().equals(method.getSimpleName())
                                    && elements.overrides(method, base, type)) {
                                relations.add(new Relation(child.id(), overridden.id(), "OVERRIDES"));
                            }
                        }
                    }
                }
            }
        }
    }

    private Symbol target(Element element) {
        if (element == null) return null;
        Symbol matched = declarations.get(element);
        // Constructors synthesized by javac have no explicit location. Refer to their class.
        if (matched == null && element.getKind() == javax.lang.model.element.ElementKind.CONSTRUCTOR) {
            matched = declarations.get(element.getEnclosingElement());
        }
        return matched;
    }

    Analysis finish() {
        symbols.sort(Comparator.comparing(Symbol::file).thenComparingInt(Symbol::startByte)
                .thenComparing(Symbol::signature));
        var byId = new HashMap<String, Symbol>();
        var byName = new HashMap<String, List<Symbol>>();
        for (Symbol symbol : symbols) {
            if (byId.putIfAbsent(symbol.id(), symbol) != null) {
                throw new IllegalStateException("Duplicate Java declaration ID.");
            }
            if (symbol.kind().equals("method") || symbol.kind().equals("type")) {
                byName.computeIfAbsent(symbol.name(), key -> new ArrayList<>()).add(symbol);
            }
        }
        pending.sort(Comparator.comparing((Pending p) -> p.owner.file()).thenComparingInt(Pending::start)
                .thenComparingInt(Pending::end).thenComparing(Pending::op));
        List<Site> sites = new ArrayList<>(pending.size());
        for (var p : pending) {
            Symbol destination = target(p.target);
            String resolution;
            String id = null;
            List<String> candidates = List.of();
            String name = p.name;
            boolean structural = p.op.equals("READ") || p.op.equals("WRITE") || p.op.equals("USES_TYPE");
            if (destination != null && !p.error && p.overloads != null) {
                // javac's choice stands only if no other overload could take the erroneous arguments.
                if (distinct(p.overloads) == 1) {
                    id = destination.id();
                    resolution = p.partial || syntheticAccessors.contains(p.target) ? "inferred" : "resolved";
                    candidates = List.of(id);
                } else {
                    resolution = "ambiguous";
                    candidates = projectIds(p.overloads);
                }
            } else if (destination != null && !p.error) {
                id = destination.id();
                resolution = syntheticAccessors.contains(p.target) ? "inferred" : "resolved";
                candidates = List.of(id);
            } else if (structural) {
                // Local fields and type uses require positively identified declarations.
                continue;
            } else if (!p.error && p.target instanceof ExecutableElement method
                    && method.getEnclosingElement() instanceof TypeElement type
                    && type.asType().getKind() == TypeKind.DECLARED && !declarations.containsKey(type)) {
                candidates = p.overloads == null ? List.of() : projectIds(p.overloads);
                if (candidates.isEmpty()) {
                    resolution = "external";
                    name = type.getQualifiedName() + "#" + method.getSimpleName();
                } else {
                    resolution = "ambiguous";
                }
            } else {
                var options = byName.getOrDefault(p.name, List.of());
                candidates = candidates(p, options, byId);
                if (candidates.size() == 1 && !p.error) {
                    resolution = "inferred";
                    id = candidates.getFirst();
                } else if (candidates.size() > 1) {
                    resolution = "ambiguous";
                } else {
                    resolution = "unresolved";
                }
            }
            sites.add(new Site(p.owner.id(), id, name, p.op, resolution, p.line, p.start, p.end,
                    p.dispatch, p.condition, candidates));
        }
        return new Analysis(List.copyOf(symbols), List.copyOf(sites),
                relations.stream().sorted(Comparator.comparing(Relation::from)
                        .thenComparing(Relation::to).thenComparing(Relation::kind)).toList(),
                List.copyOf(limitations));
    }

    /** Overloads that map to the same declaration, such as an implicit constructor and its class, count once. */
    private int distinct(List<ExecutableElement> overloads) {
        var seen = new HashSet<Object>();
        for (var method : overloads) {
            Symbol declared = target(method);
            seen.add(declared == null ? method : declared.id());
        }
        return seen.size();
    }

    private List<String> projectIds(List<ExecutableElement> overloads) {
        var ids = new LinkedHashSet<String>();
        overloads.stream().map(this::target).filter(s -> s != null)
                .sorted(Comparator.comparing(Symbol::file).thenComparingInt(Symbol::startByte))
                .forEach(s -> ids.add(s.id()));
        return List.copyOf(ids);
    }

    private List<String> candidates(Pending p, List<Symbol> options, Map<String, Symbol> byId) {
        Symbol enclosing = p.owner;
        while (enclosing != null && !enclosing.kind().equals("type")) enclosing = byId.get(enclosing.parent());
        if (enclosing == null) return List.of();
        var ids = new ArrayList<String>();
        for (var option : options) {
            if (option.kind().equals("type") && p.op.equals("CONSTRUCT") && p.arity == 0
                    && (option.name().equals(p.qualifier) || option.signature().equals(p.qualifier))
                    && implicitConstructor(option, byId)) {
                // Mirrors target(): javac's implicit constructor of a class refers to the class itself.
                ids.add(option.id());
                continue;
            }
            if (!option.kind().equals("method")) continue;
            var type = byId.get(option.parent());
            if (type == null || !type.kind().equals("type")) continue;
            if (p.qualifier.isEmpty() || p.qualifier.equals("this")) {
                if (!type.id().equals(enclosing.id())) continue;
            } else if (!type.name().equals(p.qualifier) && !type.signature().equals(p.qualifier)) {
                continue;
            }
            int count = parameters.getOrDefault(option.id(), -1);
            if (p.arity >= 0 && count != p.arity
                    && !(varargs.contains(option.id()) && p.arity >= count - 1)) continue;
            ids.add(option.id());
        }
        return List.copyOf(ids);
    }

    private boolean implicitConstructor(Symbol type, Map<String, Symbol> byId) {
        if (!"Declares a class.".equals(type.summary())) return false;
        if (constructors == null) {
            constructors = new HashSet<>();
            for (Symbol s : symbols) {
                Symbol owner = byId.get(s.parent());
                if (s.kind().equals("method") && owner != null && owner.kind().equals("type") && s.name().equals(owner.name())) {
                    constructors.add(owner.id());
                }
            }
        }
        return !constructors.contains(type.id());
    }
}
