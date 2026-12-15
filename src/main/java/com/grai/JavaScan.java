package com.grai;

import com.grai.Model.Source;
import com.grai.Model.Symbol;
import com.sun.source.tree.*;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.ArrayType;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.ElementFilter;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/** Extracts facts without rendering arbitrary syntax trees, comments, literals or compiler diagnostics. */
final class JavaScan extends TreePathScanner<Void, Symbol> {
    private static final Set<String> ENTRY = Set.of("RequestMapping", "GetMapping", "PostMapping",
            "DeleteMapping", "PutMapping", "PatchMapping", "Scheduled", "EventListener",
            "KafkaListener", "JmsListener", "RabbitListener", "MessageMapping", "SubscribeMapping",
            "QueryMapping", "MutationMapping", "SubscriptionMapping");
    private static final Set<String> HTTP_VERBS = Set.of("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS");
    private static final Set<String> JAX_RS = Set.of("javax.ws.rs", "jakarta.ws.rs");
    private static final Set<String> JQWIK = Set.of("net.jqwik.api");
    private static final Set<String> TEST = Set.of("Test", "ParameterizedTest", "RepeatedTest",
            "TestFactory", "TestTemplate", "Testable");
    private final Trees trees;
    private final CompilationUnitTree unit;
    private final Source source;
    private final JavaFacts facts;
    private final SourcePositions positions;
    private final JavaOffsets offsets;
    private final Types types;
    private final JavaAnalyzer.Problems problems;
    private final String packageName;
    private final Map<String, Integer> occurrences = new HashMap<>();
    private final Map<String, Integer> syntheticOrdinals = new HashMap<>();
    /** The declaration that owns the sites of each lambda: its nearest enclosing non-lambda. */
    private final Map<String, Symbol> lambdaOwners = new HashMap<>();
    private final Map<Tree, Map<String, VariableTree>> variables = new IdentityHashMap<>();
    private final MessageDigest sha;
    private final Elements elements;

    JavaScan(JavacTask task, Trees trees, CompilationUnitTree unit, Source source, JavaFacts facts,
             boolean semantic, JavaAnalyzer.Problems problems) {
        this.trees = trees;
        this.unit = unit;
        this.source = source;
        this.facts = facts;
        this.problems = problems;
        this.types = semantic ? task.getTypes() : null;
        this.elements = semantic ? task.getElements() : null;
        this.positions = trees.getSourcePositions();
        this.offsets = new JavaOffsets(source.text());
        this.packageName = unit.getPackageName() == null ? "" : typeName(unit.getPackageName()) + ".";
        try {
            sha = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private int lo(Tree tree) { return (int) positions.getStartPosition(unit, tree); }
    private int hi(Tree tree) { return (int) positions.getEndPosition(unit, tree); }
    private int line(int pos) { return (int) unit.getLineMap().getLineNumber(pos); }
    private boolean explicit(Tree tree) { return lo(tree) >= 0 && hi(tree) > lo(tree) && hi(tree) <= source.text().length(); }
    private Element element() { return types == null ? null : trees.getElement(getCurrentPath()); }

    private String syntheticName(Symbol parent, String role) {
        String scope = (parent == null ? "" : parent.id()) + ":" + role;
        return role + "@" + syntheticOrdinals.merge(scope, 1, Integer::sum);
    }

    private Symbol declare(Tree node, Symbol parent, String kind, String name, String signature,
                           String summary, boolean test, boolean entry) {
        Element binding = node instanceof LambdaExpressionTree || node instanceof BlockTree ? null : element();
        return declare(node, parent, kind, name, signature, summary, test, entry, binding, null);
    }

    // The signature a syntax-only scan gives a declaration. Attributed scans record it
    // where it differs, so a description written in that mode is still recognised.
    private String syntax(Symbol symbol) {
        return symbol.syntax() == null ? symbol.signature() : symbol.syntax();
    }

    // Without a spelled signature, the declaration extends its parent's.
    private Symbol declare(Tree node, Symbol parent, String kind, String name, String signature,
                           String summary, boolean test, boolean entry, Element binding, String spelled) {
        int start = lo(node);
        int last = hi(node);
        String key = source.path() + '\0' + kind + '\0' + signature;
        int version = occurrences.merge(key, 1, Integer::sum);
        if (version > 1) {
            facts.limitations.add("duplicate_signatures");
            key += "\0" + version;
        }
        String id = HexFormat.of().formatHex(sha.digest(key.getBytes(StandardCharsets.UTF_8)), 0, 16);
        if (spelled == null) {
            spelled = parent != null && signature.startsWith(parent.signature())
                    ? syntax(parent) + signature.substring(parent.signature().length()) : signature;
        }
        Symbol result = new Symbol(id, kind, name, signature, source.path(), line(start), line(last - 1),
                offsets.at(start), offsets.at(last), parent == null ? "" : parent.id(),
                source.test() || test || parent != null && parent.test(), entry, summary,
                types != null && !spelled.equals(signature) ? spelled : null);
        facts.symbols.add(result);
        if (binding != null) facts.declarations.put(binding, result);
        return result;
    }

    @Override public Void visitClass(ClassTree node, Symbol parent) {
        if (!explicit(node)) return null;
        String name = node.getSimpleName().toString();
        if (name.isEmpty()) name = syntheticName(parent, "<anonymous>");
        String signature = parent == null ? packageName + name : parent.signature() + "." + name;
        String summary = switch (node.getKind()) {
            case INTERFACE -> "Declares an interface.";
            case ANNOTATION_TYPE -> "Declares an annotation type.";
            case ENUM -> "Declares an enumeration.";
            case RECORD -> "Declares a record.";
            default -> "Declares a class.";
        };
        var owner = declare(node, parent, "type", name, signature, summary, false, false);
        if (node.getKind() == Tree.Kind.RECORD) recordAccessors(node, owner);
        return super.visitClass(node, owner);
    }

    // javac exposes the component's field in the tree and its accessor in the language
    // model. Link the method to the same component span without inventing a method body.
    private void recordAccessors(ClassTree record, Symbol owner) {
        var bindings = new HashMap<String, ExecutableElement>();
        if (element() instanceof TypeElement type) {
            for (var component : type.getRecordComponents()) {
                bindings.put(component.getSimpleName().toString(), component.getAccessor());
            }
        }
        var explicitAccessors = new HashSet<String>();
        for (var member : record.getMembers()) {
            if (member instanceof MethodTree method && explicit(method) && method.getParameters().isEmpty()) {
                explicitAccessors.add(method.getName().toString());
            }
        }
        for (var member : record.getMembers()) {
            if (!(member instanceof VariableTree component) || !explicit(component)) continue;
            var flags = component.getModifiers().getFlags();
            if (flags.contains(Modifier.STATIC) || !flags.contains(Modifier.FINAL)) continue;
            String name = component.getName().toString();
            var binding = bindings.get(name);
            if (explicitAccessors.contains(name) || types != null && binding == null) continue;
            var accessor = declare(component, owner, "method", name, owner.signature() + "#" + name + "()",
                    "Synthetic record accessor. The source range points to the record component.",
                    false, false, binding, null);
            facts.parameters.put(accessor.id(), 0);
            if (binding != null) facts.syntheticAccessors.add(binding);
        }
    }

    @Override public Void visitMethod(MethodTree node, Symbol owner) {
        // Attributed javac trees also contain implicit constructors and synthetic calls.
        if (owner == null || !explicit(node)) return null;
        boolean constructor = node.getReturnType() == null;
        String name = constructor ? owner.name() : node.getName().toString();
        String parameters = node.getParameters().stream().map(p -> typeName(p.getType())).collect(Collectors.joining(","));
        String spelled = syntax(owner) + "#" + name + "(" + parameters + ")";
        Element binding = element();
        if (binding instanceof ExecutableElement executable && validParameters(executable)) {
            parameters = executable.getParameters().stream().map(p -> canonicalType(types.erasure(p.asType())))
                    .collect(Collectors.joining(","));
        }
        String signature = owner.signature() + "#" + name + "(" + parameters + ")";
        boolean main = name.equals("main") && node.getModifiers().getFlags().contains(Modifier.STATIC)
                && node.getReturnType() instanceof PrimitiveTypeTree ret && ret.getPrimitiveTypeKind() == TypeKind.VOID
                && (parameters.equals("java.lang.String[]") || parameters.equals("String[]"));
        boolean test = false;
        String marker = "";
        for (AnnotationTree a : node.getModifiers().getAnnotations()) {
            String annotation = typeName(a.getAnnotationType());
            String simple = annotation.substring(annotation.lastIndexOf('.') + 1);
            boolean testMarker = TEST.contains(simple) || (simple.equals("Property") || simple.equals("Example"))
                    && fromPackage(annotation, JQWIK);
            if (testMarker) test = true;
            if (testMarker || ENTRY.contains(simple) || HTTP_VERBS.contains(simple) && fromPackage(annotation, JAX_RS)) {
                marker = "@" + simple;
            }
        }
        String summary = summarize(node.getBody(), main, marker, constructor);
        var method = declare(node, owner, "method", name, signature, summary, test, main || !marker.isEmpty(),
                binding, spelled);
        facts.parameters.put(method.id(), node.getParameters().size());
        if (binding instanceof ExecutableElement executable && executable.isVarArgs()) facts.varargs.add(method.id());
        return super.visitMethod(node, method);
    }

    // A bare @GET can also describe a client call (e.g. Retrofit). Require a
    // qualified name or import and give an explicit import priority over '*'.
    private boolean fromPackage(String annotation, Set<String> packages) {
        int dot = annotation.lastIndexOf('.');
        if (dot >= 0) return packages.contains(annotation.substring(0, dot));
        boolean wildcard = false;
        for (var item : unit.getImports()) {
            if (item.isStatic() || !(item.getQualifiedIdentifier() instanceof MemberSelectTree select)) continue;
            if (select.getIdentifier().contentEquals(annotation)) return packages.contains(typeName(select.getExpression()));
            if (select.getIdentifier().contentEquals("*") && packages.contains(typeName(select.getExpression()))) {
                wildcard = true;
            }
        }
        return wildcard;
    }

    /** Only describe syntax that is directly observable. Do not infer a business outcome. */
    private static String summarize(BlockTree body, boolean main, String marker, boolean constructor) {
        var facts = new LinkedHashSet<String>();
        if (!marker.isEmpty()) facts.add("Annotated with " + marker + ".");
        if (main) facts.add("Declares a Java main method.");
        // The descriptions.bodyless switch in enrich.rs matches this fixed fact. Keep its wording.
        if (body == null) facts.add("Declares a method without a body.");
        else if (body.getStatements().isEmpty()) facts.add("Has an empty body.");
        else {
            for (var statement : body.getStatements()) {
                if (facts.size() == 3) break;
                switch (statement) {
                    case IfTree branch -> {
                        String guard = nullGuard(branch);
                        facts.add(guard == null ? "Contains a conditional branch." : guard);
                    }
                    case ReturnTree ret -> {
                        if (ret.getExpression() instanceof MethodInvocationTree call) {
                            facts.add("Returns the result of " + callLabel(call) + ".");
                        } else if (ret.getExpression() != null) facts.add("Has an explicit return value.");
                    }
                    case ThrowTree ignored -> facts.add("Contains an explicit throw.");
                    case ExpressionStatementTree expr -> {
                        if (expr.getExpression() instanceof MethodInvocationTree call) {
                            String label = callLabel(call);
                            if (!label.equals("super") && !label.equals("this")) facts.add("Invokes " + label + ".");
                        } else if (expr.getExpression() instanceof AssignmentTree) facts.add("Contains an assignment.");
                    }
                    case TryTree ignored -> facts.add("Uses a try block.");
                    case EnhancedForLoopTree ignored -> facts.add("Iterates over a sequence.");
                    case WhileLoopTree ignored -> facts.add("Uses a while loop.");
                    case ForLoopTree ignored -> facts.add("Uses a for loop.");
                    case SynchronizedTree ignored -> facts.add("Contains a synchronized block.");
                    default -> { }
                }
            }
        }
        if (facts.isEmpty()) return constructor ? "Declares a constructor." : "Method body present.";
        return String.join(" ", facts);
    }

    private static String callLabel(MethodInvocationTree call) {
        String name = switch (call.getMethodSelect()) {
            case IdentifierTree id -> id.getName().toString();
            case MemberSelectTree member -> member.getIdentifier().toString();
            default -> "";
        };
        return name.isEmpty() || name.length() > 50 ? "a method" : name;
    }

    private static String nullGuard(IfTree branch) {
        ExpressionTree test = branch.getCondition();
        while (test instanceof ParenthesizedTree p) test = p.getExpression();
        if (!(test instanceof BinaryTree binary) || test.getKind() != Tree.Kind.EQUAL_TO) return null;
        ExpressionTree subject = binary.getLeftOperand();
        if (subject.getKind() == Tree.Kind.NULL_LITERAL) subject = binary.getRightOperand();
        else if (binary.getRightOperand().getKind() != Tree.Kind.NULL_LITERAL) return null;
        if (!(subject instanceof IdentifierTree id) || id.getName().length() > 40) return null;
        StatementTree action = branch.getThenStatement();
        if (action instanceof BlockTree block && block.getStatements().size() == 1) {
            action = block.getStatements().getFirst();
        }
        if (action instanceof ReturnTree) return "Returns early if " + id.getName() + " is null.";
        if (action instanceof ThrowTree) return "Throws if " + id.getName() + " is null.";
        return null;
    }

    @Override public Void visitVariable(VariableTree node, Symbol parent) {
        if (parent != null && getCurrentPath().getParentPath().getLeaf() instanceof ClassTree && explicit(node)) {
            String name = node.getName().toString();
            var flags = node.getModifiers().getFlags();
            boolean constant = flags.contains(Modifier.STATIC) && flags.contains(Modifier.FINAL);
            parent = declare(node, parent, constant ? "constant" : "field", name, parent.signature() + "#" + name,
                    constant ? "Declares a static final field." : "Declares a field.", false, false);
        }
        return super.visitVariable(node, parent);
    }

    @Override public Void visitBlock(BlockTree node, Symbol owner) {
        if (owner != null && getCurrentPath().getParentPath().getLeaf() instanceof ClassTree && explicit(node)) {
            String name = node.isStatic() ? "<clinit>" : "<initializer>";
            owner = declare(node, owner, "method", name, owner.signature() + "#" + syntheticName(owner, name),
                    node.isStatic() ? "Static initialization block." : "Instance initialization block.", false, false);
        }
        return super.visitBlock(node, owner);
    }

    @Override public Void visitLambdaExpression(LambdaExpressionTree node, Symbol owner) {
        if (owner == null || !explicit(node)) return null;
        var lambda = declare(node, owner, "method", "<lambda>", owner.signature() + "#" + syntheticName(owner, "<lambda>"),
                "Lambda body. Its execution depends on the caller of the functional interface.", false, false);
        // A lambda cannot be described or called by name. Its calls belong to the
        // enclosing declaration, so descriptions, callers and impact include them.
        lambdaOwners.put(lambda.id(), lambdaOwners.getOrDefault(owner.id(), owner));
        return super.visitLambdaExpression(node, lambda);
    }

    @Override public Void visitMethodInvocation(MethodInvocationTree node, Symbol owner) {
        if (owner == null || !explicit(node)) return null;
        String name = "";
        String receiver = "";
        if (node.getMethodSelect() instanceof IdentifierTree id) name = id.getName().toString();
        if (node.getMethodSelect() instanceof MemberSelectTree select) {
            name = select.getIdentifier().toString();
            receiver = receiverType(select.getExpression());
        }
        boolean constructor = name.equals("this") || name.equals("super");
        Element target = element();
        String dispatch = constructor ? "constructor" : dispatch(target, receiver);
        if (!name.isEmpty()) add(node, owner, name, receiver, node.getArguments().size(),
                constructor ? "CONSTRUCT" : "CALL", dispatch, target);
        return super.visitMethodInvocation(node, owner);
    }

    @Override public Void visitNewClass(NewClassTree node, Symbol owner) {
        if (owner != null && explicit(node)) {
            String type = typeName(node.getIdentifier());
            add(node, owner, type.substring(type.lastIndexOf('.') + 1), type, node.getArguments().size(),
                    "CONSTRUCT", "constructor", element());
        }
        return super.visitNewClass(node, owner);
    }

    @Override public Void visitMemberReference(MemberReferenceTree node, Symbol owner) {
        if (owner != null && explicit(node)) {
            String type = receiverType(node.getQualifierExpression());
            String name = node.getMode() == MemberReferenceTree.ReferenceMode.NEW
                    ? type.substring(type.lastIndexOf('.') + 1) : node.getName().toString();
            add(node, owner, name, type, -1, "REFERENCE", "reference", element());
        }
        return super.visitMemberReference(node, owner);
    }

    // In syntax-only mode a receiver often names a local, a parameter or a field.
    // These are candidate hints only. Never upgrade a syntax match to "resolved".
    private String receiverType(ExpressionTree expression) {
        if (types != null) return typeName(expression);
        if (expression instanceof NewClassTree created) return typeName(created.getIdentifier());
        boolean explicitThis = expression instanceof MemberSelectTree select
                && select.getExpression() instanceof IdentifierTree id && id.getName().contentEquals("this");
        if (!(expression instanceof IdentifierTree) && !explicitThis) return typeName(expression);
        String variable = explicitThis ? ((MemberSelectTree) expression).getIdentifier().toString() : typeName(expression);
        for (TreePath path = getCurrentPath(); path != null; path = path.getParentPath()) {
            Tree scope = path.getLeaf();
            if (!(scope instanceof ClassTree) && (explicitThis || !(scope instanceof MethodTree
                    || scope instanceof BlockTree || scope instanceof LambdaExpressionTree))) continue;
            var match = variables.computeIfAbsent(scope, JavaScan::namesIn).get(variable);
            if (match == null || scope instanceof BlockTree && lo(match) >= lo(expression)) continue;
            String hint = typeName(match.getType());
            if ((hint.equals("?") || hint.equals("var")) && match.getInitializer() instanceof NewClassTree created) {
                return typeName(created.getIdentifier());
            }
            return hint;
        }
        return explicitThis ? "?" : variable;
    }

    private static Map<String, VariableTree> namesIn(Tree scope) {
        Iterable<? extends Tree> members = switch (scope) {
            case ClassTree type -> type.getMembers();
            case BlockTree block -> block.getStatements();
            case MethodTree method -> method.getParameters();
            case LambdaExpressionTree lambda -> lambda.getParameters();
            default -> throw new IllegalArgumentException("Unsupported scope.");
        };
        var names = new HashMap<String, VariableTree>();
        for (var member : members) {
            if (member instanceof VariableTree variable) names.put(variable.getName().toString(), variable);
        }
        return names;
    }

    @Override public Void visitIdentifier(IdentifierTree node, Symbol owner) {
        if (!node.getName().contentEquals("this") && !node.getName().contentEquals("super")) use(node, owner);
        return null;
    }

    @Override public Void visitMemberSelect(MemberSelectTree node, Symbol owner) {
        use(node, owner);
        return super.visitMemberSelect(node, owner);
    }

    private void use(Tree node, Symbol owner) {
        if (owner == null || types == null || !explicit(node)) return;
        Element value = element();
        if (value == null) return;
        String name = value.getSimpleName().toString();
        if (value instanceof TypeElement) {
            add(node, owner, name, "", -1, "USES_TYPE", "type", value);
        } else if (value.getKind().isField()) {
            Tree parent = getCurrentPath().getParentPath().getLeaf();
            boolean assignment = parent instanceof AssignmentTree a && a.getVariable() == node;
            boolean update = parent instanceof CompoundAssignmentTree c && c.getVariable() == node
                    || switch (parent.getKind()) {
                        case PREFIX_INCREMENT, POSTFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_DECREMENT -> true;
                        default -> false;
                    };
            if (!assignment) add(node, owner, name, "", -1, "READ", "field", value);
            if (assignment || update) add(node, owner, name, "", -1, "WRITE", "field", value);
        }
    }

    private void add(Tree node, Symbol owner, String name, String receiver, int arity, String op,
                     String dispatch, Element target) {
        int start = lo(node);
        int end = hi(node);
        boolean error;
        List<ExecutableElement> overloads = null;
        boolean partial = false;
        List<? extends ExpressionTree> arguments = switch (node) {
            case MethodInvocationTree call -> call.getArguments();
            case NewClassTree creation -> creation.getArguments();
            default -> null;
        };
        if (types != null && target instanceof ExecutableElement method && arguments != null
                && arguments.stream().allMatch(this::explicit)) {
            // javac reports a missing or inapplicable target in the head: the receiver, name, type and
            // parentheses. An error only inside the arguments, or in an anonymous class body whose members
            // own their sites, leaves javac's binding usable when no other overload could apply.
            ClassTree body = node instanceof NewClassTree creation ? creation.getClassBody() : null;
            int tail = body == null || lo(body) < start ? end : lo(body);
            boolean head = arguments.isEmpty() ? problems.at(source.path(), start, tail)
                    : problems.at(source.path(), start, lo(arguments.getFirst()))
                    || problems.at(source.path(), hi(arguments.getLast()), tail);
            error = head || problems.hasUnlocatedError() && invalidExpression(node);
            boolean uncertain = !error && (!arguments.isEmpty()
                    && problems.at(source.path(), lo(arguments.getFirst()), hi(arguments.getLast()))
                    || erroneousArguments(arguments) || !validParameters(method));
            if (uncertain) {
                Lookup lookup = scope(method, node);
                overloads = overloads(method, lookup.type(), arguments.size());
                partial = lookup.partial();
            }
        } else {
            error = problems.at(source.path(), start, end)
                    || types != null && problems.hasUnlocatedError() && invalidExpression(node)
                    || target instanceof ExecutableElement method && !validParameters(method);
        }
        facts.pending.add(new JavaFacts.Pending(lambdaOwners.getOrDefault(owner.id(), owner), name, receiver, arity, op,
                line(start), offsets.at(start), offsets.at(end), dispatch, condition(), target, error,
                overloads, partial));
    }

    private boolean erroneousArguments(List<? extends ExpressionTree> arguments) {
        for (var argument : arguments) {
            if (uncertain(trees.getTypeMirror(new TreePath(getCurrentPath(), argument)), new HashSet<>())) return true;
        }
        return false;
    }

    /** True when a type contains a missing type anywhere, as in Missing[] or List<Missing>, or names a
     * class with a missing supertype. javac cannot tell which overload such an argument fits. */
    private boolean uncertain(TypeMirror type, Set<Element> seen) {
        if (type == null) return false;
        // Switch on the kind: javac's intersection and union types are also declared types.
        return switch (type.getKind()) {
            case ERROR -> true;
            case ARRAY -> uncertain(((ArrayType) type).getComponentType(), seen);
            case DECLARED -> ((DeclaredType) type).asElement() instanceof TypeElement element && !complete(element)
                    || ((DeclaredType) type).getTypeArguments().stream().anyMatch(argument -> uncertain(argument, seen));
            case WILDCARD -> uncertain(((javax.lang.model.type.WildcardType) type).getExtendsBound(), seen)
                    || uncertain(((javax.lang.model.type.WildcardType) type).getSuperBound(), seen);
            case TYPEVAR -> type instanceof javax.lang.model.type.TypeVariable variable && seen.add(variable.asElement())
                    && (uncertain(variable.getUpperBound(), seen) || uncertain(variable.getLowerBound(), seen));
            case INTERSECTION -> ((javax.lang.model.type.IntersectionType) type).getBounds().stream()
                    .anyMatch(bound -> uncertain(bound, seen));
            case UNION -> ((javax.lang.model.type.UnionType) type).getAlternatives().stream()
                    .anyMatch(alternative -> uncertain(alternative, seen));
            default -> false;
        };
    }

    /** Same-name, arity-compatible competitors in javac's lookup scope, always including javac's choice. */
    private List<ExecutableElement> overloads(ExecutableElement method, TypeElement scope, int arity) {
        var result = new ArrayList<ExecutableElement>();
        if (scope != null) {
            for (var member : members(scope, method.getKind() == ElementKind.CONSTRUCTOR)) {
                if (member.getKind() != method.getKind() || !member.getSimpleName().contentEquals(method.getSimpleName())
                        || elements.isBridge(member)) continue;
                int count = member.getParameters().size();
                if (count == arity || member.isVarArgs() && arity >= count - 1) result.add(member);
            }
        }
        if (!result.contains(method)) result.add(method);
        return result;
    }

    private List<ExecutableElement> members(TypeElement type, boolean constructors) {
        if (constructors) return ElementFilter.constructorsIn(type.getEnclosedElements());
        return facts.members.computeIfAbsent(type, t -> ElementFilter.methodsIn(elements.getAllMembers(t)));
    }

    /** The type javac searched, and whether a missing supertype could hide a competitor from that search. */
    private record Lookup(TypeElement type, boolean partial) {}

    private Lookup lookup(TypeElement type, boolean hidden) {
        return new Lookup(type, hidden || type == null || !complete(type));
    }

    /** The type javac searched: the declaring type of a constructor, the receiver's type or the comb rule. */
    private Lookup scope(ExecutableElement method, Tree node) {
        TypeElement declaring = method.getEnclosingElement() instanceof TypeElement type ? type : null;
        if (method.getKind() == ElementKind.CONSTRUCTOR || !(node instanceof MethodInvocationTree call)) {
            return lookup(declaring, false);
        }
        if (call.getMethodSelect() instanceof MemberSelectTree select) {
            TreePath receiver = new TreePath(new TreePath(getCurrentPath(), select), select.getExpression());
            if (trees.getElement(receiver) instanceof TypeElement type) return lookup(type, false);
            TypeMirror type = trees.getTypeMirror(receiver);
            if (type != null && (type.getKind() == TypeKind.DECLARED || type.getKind() == TypeKind.TYPEVAR)
                    && types.asElement(types.erasure(type)) instanceof TypeElement element) return lookup(element, false);
            return lookup(declaring, false);
        }
        // An unqualified name binds in the innermost enclosing class that has a member of that name.
        // A class the search passes over may still inherit such a member from a missing supertype.
        boolean hidden = false;
        for (TreePath path = getCurrentPath(); path != null; path = path.getParentPath()) {
            if (!(path.getLeaf() instanceof ClassTree) || !(trees.getElement(path) instanceof TypeElement type)) continue;
            if (members(type, false).stream().anyMatch(m -> m.getSimpleName().contentEquals(method.getSimpleName()))) {
                return lookup(type, hidden);
            }
            hidden |= !complete(type);
        }
        return lookup(declaring, hidden);
    }

    /** False when the type or a transitive supertype is missing, so javac could not see every competitor. */
    private boolean complete(TypeElement scope) {
        Boolean known = facts.complete.get(scope);
        if (known != null) return known;
        boolean result = scope.asType().getKind() != TypeKind.ERROR;
        var seen = new HashSet<Element>();
        var queue = new ArrayDeque<TypeElement>();
        queue.add(scope);
        while (result && !queue.isEmpty()) {
            TypeElement current = queue.remove();
            // getInterfaces keeps a missing interface, which Types.directSupertypes leaves out.
            var parents = new ArrayList<TypeMirror>(current.getInterfaces());
            parents.add(current.getSuperclass());
            for (TypeMirror parent : parents) {
                if (parent.getKind() == TypeKind.ERROR) {
                    result = false;
                    break;
                }
                if (types.asElement(parent) instanceof TypeElement element && seen.add(element)) queue.add(element);
            }
        }
        facts.complete.put(scope, result);
        return result;
    }

    // A source-less compiler error cannot be assigned to every declaration.
    // Reject erroneous expressions and receivers even when javac recovered a target.
    private boolean invalidExpression(Tree node) {
        TreePath path = getCurrentPath();
        if (errorType(path)) return true;
        if (node instanceof MethodInvocationTree call) {
            node = call.getMethodSelect();
            path = new TreePath(path, node);
        }
        ExpressionTree receiver = switch (node) {
            case MemberSelectTree select -> select.getExpression();
            case MemberReferenceTree reference -> reference.getQualifierExpression();
            case NewClassTree creation -> creation.getEnclosingExpression();
            default -> null;
        };
        return receiver != null && errorType(new TreePath(path, receiver));
    }

    private boolean errorType(TreePath path) {
        TypeMirror type = trees.getTypeMirror(path);
        return type != null && type.getKind() == TypeKind.ERROR;
    }

    private static boolean validParameters(ExecutableElement method) {
        return method.getParameters().stream().allMatch(p -> {
            TypeMirror type = p.asType();
            while (type instanceof ArrayType array) type = array.getComponentType();
            return type.getKind() != TypeKind.ERROR;
        });
    }

    // TypeMirror.toString() can expose arbitrary string values of type-use annotations
    // even after erasing generics. Build the key only from declaration names and ranks.
    private static String canonicalType(TypeMirror type) {
        if (type instanceof ArrayType array) return canonicalType(array.getComponentType()) + "[]";
        if (type instanceof DeclaredType declared && declared.asElement() instanceof TypeElement element) {
            return (element.getQualifiedName().isEmpty() ? element.getSimpleName() : element.getQualifiedName()).toString();
        }
        return type.getKind().isPrimitive() ? type.getKind().name().toLowerCase(java.util.Locale.ROOT) : "?";
    }

    private static String dispatch(Element target, String receiver) {
        if (!(target instanceof ExecutableElement method)) return "unknown";
        if (method.getModifiers().contains(Modifier.STATIC)) return "static";
        if (receiver.equals("super") || method.getModifiers().contains(Modifier.PRIVATE)) return "special";
        return method.getEnclosingElement().getKind().isInterface() ? "interface" : "virtual";
    }

    private String condition() {
        for (TreePath path = getCurrentPath(); path.getParentPath() != null; path = path.getParentPath()) {
            Tree current = path.getLeaf();
            Tree outer = path.getParentPath().getLeaf();
            // The enclosing method owns a lambda's sites. Their condition keeps
            // that the call runs only when the lambda does.
            if (outer instanceof LambdaExpressionTree) return "lambda body";
            if (outer instanceof MethodTree || outer instanceof ClassTree) break;
            if (outer instanceof IfTree branch && current != branch.getCondition()) {
                return current == branch.getThenStatement() ? "if branch" : "else branch";
            }
            if (outer instanceof ConditionalExpressionTree branch && current != branch.getCondition()) {
                return "conditional expression branch";
            }
            if (outer instanceof CaseTree) return "switch case";
            if (outer instanceof ForLoopTree || outer instanceof EnhancedForLoopTree
                    || outer instanceof WhileLoopTree || outer instanceof DoWhileLoopTree) return "loop";
            if (outer instanceof CatchTree) return "catch block";
            if (outer instanceof BinaryTree binary && current == binary.getRightOperand()
                    && (binary.getKind() == Tree.Kind.CONDITIONAL_AND || binary.getKind() == Tree.Kind.CONDITIONAL_OR)) {
                return "short-circuit operand";
            }
        }
        return "";
    }

    /** Erase syntax-only type arguments and skip annotations, especially annotation values. */
    private static String typeName(Tree node) {
        return switch (node) {
            case IdentifierTree id -> id.getName().toString();
            case MemberSelectTree select -> typeName(select.getExpression()) + "." + select.getIdentifier();
            case ParameterizedTypeTree p -> typeName(p.getType());
            case ArrayTypeTree a -> typeName(a.getType()) + "[]";
            case AnnotatedTypeTree a -> typeName(a.getUnderlyingType());
            case PrimitiveTypeTree p -> p.getPrimitiveTypeKind().name().toLowerCase(java.util.Locale.ROOT);
            case null, default -> "?";
        };
    }
}
