'use strict';

// One compiler run over the immutable scan supplied by Rust. No ts.sys,
// filesystem compiler host, language service plugins, emit or project imports.
const ts = require('typescript');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path').posix;

const ROOT = '/project';
const LIB = '/compiler';
const flags = ts.SyntaxKind;

function projectPath(relative) {
    const file = path.resolve(ROOT, relative);
    if (file !== ROOT + '/' + relative || relative.includes('\\') || relative.includes('\0')) {
        throw new Error('Invalid relative path');
    }
    return file;
}

// Only options affecting the virtual module search path are read. In particular,
// project configs cannot request plugins, emit output or load other packages.
function moduleOptions(configs, defaults, limitations) {
    const documents = new Map();
    for (const [file, text] of Object.entries(configs)) {
        const name = projectPath(file);
        const doc = ts.parseConfigFileTextToJson(name, text);
        if (doc.error || !doc.config) limitations.add('ts_config_errors');
        documents.set(name, doc.config || {});
    }
    const cache = new Map();
    function parse(name, stack = new Set()) {
        if (cache.has(name)) return cache.get(name);
        const result = {options: {}, scope: {}};
        if (stack.has(name) || stack.size > 32) {
            limitations.add('ts_config_errors');
            return result;
        }
        const config = documents.get(name);
        const dir = path.dirname(name);
        const {options, scope} = result;
        stack.add(name);
        for (const parent of [config.extends || []].flat()) {
            if (typeof parent === 'string' && parent.startsWith('.')) {
                const base = path.resolve(dir, parent);
                const found = [base, base + '.json', base + '/tsconfig.json'].find(p => documents.has(p));
                if (found) {
                    const inherited = parse(found, stack);
                    Object.assign(options, inherited.options);
                    Object.assign(scope, inherited.scope);
                    continue;
                }
            }
            limitations.add('ts_config_inheritance_incomplete');
        }
        stack.delete(name);
        // Scope selects aliases only. Keep all GRAI sources in the compiler.
        // Compile inherited glob rules relative to the config declaring them.
        for (const key of ['files', 'include', 'exclude']) {
            if (!Object.hasOwn(config, key)) continue;
            const list = config[key];
            if (!Array.isArray(list) || !list.every(s => typeof s === 'string')) {
                limitations.add('ts_config_errors');
            } else if (key === 'files') {
                scope.files = new Set(list.map(file => path.resolve(dir, file)));
            } else {
                const patterns = ts.getFileMatcherPatterns(dir, key === 'exclude' ? list : undefined,
                    key === 'include' ? list : undefined, true, ROOT);
                const pattern = key === 'include' ? patterns.includeFilePattern : patterns.excludePattern;
                scope[key] = pattern ? new RegExp(pattern) : null;
            }
        }
        const opts = config.compilerOptions || {};
        if (typeof opts.baseUrl === 'string') options.baseUrl = path.resolve(dir, opts.baseUrl);
        if (opts.paths) {
            const entries = Object.entries(opts.paths);
            if (entries.every(([key, values]) => key.split('*').length <= 2 && Array.isArray(values)
                && values.every(v => typeof v === 'string' && v.split('*').length <= 2))) {
                options.paths = Object.fromEntries(entries);
                options.pathsBasePath = dir;
            } else {
                limitations.add('ts_config_errors');
            }
        }
        cache.set(name, result);
        return result;
    }
    // Solution-style configs often split application and test aliases. Resolve
    // an unambiguous app/test companion alongside its local tsconfig.json.
    function applies(name, file) {
        if (!documents.has(name)) return false;
        const {files, include, exclude} = parse(name).scope;
        if (files?.has(file)) return true;
        if (exclude?.test(file)) return false;
        return include === undefined ? !files : !!include?.test(file);
    }
    const directories = new Map();
    function nearest(dir) {
        if (directories.has(dir)) return directories.get(dir);
        if (dir === '/') return defaults;
        const config = dir + '/tsconfig.json';
        const options = documents.has(config) ? {...defaults, ...parse(config).options} : nearest(path.dirname(dir));
        directories.set(dir, options);
        return options;
    }
    return from => {
        const fileDir = path.dirname(from);
        const main = nearest(fileDir);
        const test = /(?:^|\/)(?:tests?|__tests__)\/|\.(?:test|spec)\.[cm]?tsx?$/.test(from);
        for (let dir = fileDir; dir !== '/'; dir = path.dirname(dir)) {
            const names = test ? ['spec', 'test', 'app'] : ['app'];
            const config = names.map(n => dir + '/tsconfig.' + n + '.json').find(n => applies(n, from));
            if (config) {
                if (!directories.has(config)) directories.set(config, {...main, ...parse(config).options});
                return directories.get(config);
            }
            if (documents.has(dir + '/tsconfig.json')) break;
        }
        return main;
    };
}

function compile(files, configs, limitations) {
    const sources = new Map(files.map(file => [projectPath(file.path), file.text]));
    if (sources.size !== files.length) throw new Error('Duplicate input path');
    const options = {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler,
        jsx: ts.JsxEmit.Preserve,
        allowImportingTsExtensions: true,
        noEmit: true,
        skipLibCheck: true,
        types: [],
    };
    // Use a separate virtual directory for the compiler's trusted standard declarations.
    // Even a triple-slash path in project source cannot choose a host filesystem path.
    const compilerDir = path.dirname(require.resolve('typescript'));
    const libs = new Map(fs.readdirSync(compilerDir)
        .filter(name => /^lib(?:\.[a-z0-9.-]+)?\.d\.ts$/.test(name))
        .map(name => [LIB + '/' + name, path.join(compilerDir, name)]));
    const roots = [...sources.keys()];
    const forFile = moduleOptions(configs, options, limitations);
    const caches = new Map();
    function readFile(name) {
        if (!sources.has(name) && libs.has(name)) sources.set(name, fs.readFileSync(libs.get(name), 'utf8'));
        return sources.get(name);
    }
    function resolve(specifier, from) {
        const opts = forFile(from);
        if (!caches.has(opts)) caches.set(opts, ts.createModuleResolutionCache(ROOT, s => s, opts));
        return ts.resolveModuleName(specifier, from, opts, host, caches.get(opts));
    }
    const host = {
        fileExists: name => sources.has(name) || libs.has(name),
        readFile,
        getSourceFile(name, version) {
            const text = readFile(name);
            if (text !== undefined) return ts.createSourceFile(name, text, version, true);
        },
        getDefaultLibFileName: () => LIB + '/lib.es2022.full.d.ts',
        getDefaultLibLocation: () => LIB,
        writeFile: () => { throw new Error('No compiler output allowed'); },
        getCurrentDirectory: () => ROOT,
        getCanonicalFileName: name => name,
        useCaseSensitiveFileNames: () => true,
        getNewLine: () => '\n',
        getDirectories: () => [],
        resolveModuleNameLiterals: (specifiers, from) => specifiers.map(s => resolve(s.text, from)),
    };
    const program = ts.createProgram(roots, options, host);
    if (program.getSyntacticDiagnostics().length) limitations.add('ts_parse_errors');
    return {program, checker: program.getTypeChecker(), resolve};
}

// TypeScript offsets are UTF-16 code units; Graph source ranges use UTF-8 bytes.
// A table makes repeated positions linear in the file size, including emoji.
function positions(source) {
    const text = source.text;
    const offsets = new Uint32Array(text.length + 1);
    let bytes = 0;
    for (let i = 0; i < text.length; i++) {
        offsets[i] = bytes;
        const cp = text.codePointAt(i);
        bytes += cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4;
        if (cp > 65535) offsets[++i] = bytes - 4;
    }
    offsets[text.length] = bytes;
    return node => {
        const start = ts.isSourceFile(node) ? 0 : node.getStart(source);
        const end = node.getEnd();
        return {
            startByte: offsets[start], endByte: offsets[end],
            startLine: source.getLineAndCharacterOfPosition(start).line + 1,
            endLine: source.getLineAndCharacterOfPosition(Math.max(start, end - 1)).line + 1,
        };
    };
}

// SCIP anchors must point to a single token with the same spelling, even
// when the full call includes a receiver, type arguments or nested calls.
function identifier(node, spelling, span) {
    if (!node) return;
    if (ts.isPropertyAccessExpression(node)) node = node.name;
    if (ts.isQualifiedName(node)) node = node.right;
    if (!ts.isIdentifier(node) || node.getText() !== spelling) return;
    const {startByte, endByte} = span(node);
    return [startByte, endByte];
}

function modifier(node, kind) {
    return !!node.modifiers?.some(m => m.kind === kind);
}

function nameOf(node) {
    if (!node) return '';
    if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) return node.text;
    if (ts.isQualifiedName(node)) return nameOf(node.right);
    if (ts.isPropertyAccessExpression(node)) return nameOf(node.name);
    if (ts.isElementAccessExpression(node)) return nameOf(node.argumentExpression);
    if (ts.isStringLiteralLike(node) && /^[$\p{ID_Start}][$\p{ID_Continue}]{0,127}$/u.test(node.text)) return node.text;
    if (node.kind === flags.SuperKeyword) return 'super';
    return '';
}

// Keep signature labels stable without copying literal values, comments, or
// arbitrarily long type expressions into the graph.
function typeName(node, depth = 0) {
    if (!node || depth > 4) return '?';
    const nested = n => typeName(n, depth + 1);
    if (ts.isTypeReferenceNode(node)) return nameOf(node.typeName) || '?';
    if (ts.isArrayTypeNode(node)) return nested(node.elementType) + '[]';
    if (ts.isParenthesizedTypeNode(node)) return nested(node.type);
    if (ts.isFunctionTypeNode(node)) return 'function';
    if (ts.isTypeLiteralNode(node)) return 'object';
    if (ts.isTupleTypeNode(node)) return 'tuple';
    if (ts.isUnionTypeNode(node) || ts.isIntersectionTypeNode(node)) {
        return node.types.slice(0, 6).map(nested).join(ts.isUnionTypeNode(node) ? '|' : '&');
    }
    return ts.tokenToString(node.kind) || '?';
}

function parameters(fn) {
    return '(' + fn.parameters.map(p => (p.dotDotDotToken ? '...' : '') + typeName(p.type)
        + (p.questionToken || p.initializer ? '?' : '')).join(',') + ')';
}

function callable(node) {
    return node && (ts.isArrowFunction(node) || ts.isFunctionExpression(node));
}

function testMarker(call, checker) {
    let callee = call.expression;
    if (ts.isCallExpression(callee) && nameOf(callee.expression) === 'each') callee = callee.expression;
    while (ts.isPropertyAccessExpression(callee)
        && ['only', 'skip', 'todo', 'each', 'concurrent', 'failing'].includes(callee.name.text)) {
        callee = callee.expression;
    }
    if (!ts.isIdentifier(callee)) return '';
    const symbol = checker.getSymbolAtLocation(callee);
    const declaration = symbol?.declarations?.[0];
    const name = declaration && ts.isImportSpecifier(declaration)
        ? nameOf(declaration.propertyName || declaration.name) : callee.text;
    if (!['test', 'it', 'describe', 'suite'].includes(name)) return '';
    if (symbol && symbol.flags & ts.SymbolFlags.Alias && checker.getAliasedSymbol(symbol).declarations?.some(
        d => !d.getSourceFile().isDeclarationFile && (ts.isFunctionDeclaration(d)
            || ts.isVariableDeclaration(d) && callable(d.initializer)))) return '';
    if (declaration && !ts.isImportSpecifier(declaration) && !ts.isImportClause(declaration)
        && !declaration.getSourceFile().isDeclarationFile) return '';
    return call.arguments.some(arg => callable(arg)) || ts.isStringLiteralLike(call.arguments[0] || call) ? name : '';
}

function declaration(node, checker) {
    const name = nameOf(node.name);
    if (ts.isClassLike(node)) return ['type', name || '<default>', 'Declares a class.'];
    if (ts.isInterfaceDeclaration(node)) return ['type', name, 'Declares an interface.'];
    if (ts.isTypeAliasDeclaration(node)) return ['type', name, 'Declares a type alias.'];
    if (ts.isEnumDeclaration(node)) return ['type', name, 'Declares an enumeration.'];
    if (ts.isModuleDeclaration(node)) return ['type', name || '<namespace>', 'Declares a namespace.'];
    if (ts.isEnumMember(node)) return ['constant', name, 'Declares an enum member.'];
    if (ts.isConstructorDeclaration(node)) return ['method', 'constructor', 'Declares a constructor.', node];
    if (ts.isClassStaticBlockDeclaration(node)) return ['method', '<clinit>', 'Static initialization block.'];
    if (ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isMethodSignature(node)
        || ts.isAccessor(node) || ts.isCallSignatureDeclaration(node) || ts.isConstructSignatureDeclaration(node)) {
        const label = name || (ts.isCallSignatureDeclaration(node) ? '<call>' :
            ts.isConstructSignatureDeclaration(node) ? '<new>' : '<default>');
        return ['method', label, node.body ? 'Method body present.' : 'Declares a method without a body.', node];
    }
    if (ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node)
        || ts.isPropertySignature(node) || ts.isPropertyAssignment(node)) {
        if (callable(node.initializer)) return ['method', name, 'Declares a function.', node.initializer];
        if (ts.isPropertyAssignment(node)) return;
        if (ts.isVariableDeclaration(node)) {
            const scope = node.parent.parent?.parent;
            if (!scope || !(ts.isSourceFile(scope) || ts.isModuleBlock(scope))) return;
            if (node.parent.flags & ts.NodeFlags.Const) return ['constant', name, 'Declares a constant.'];
        }
        if (ts.isFunctionTypeNode(node.type || node)) {
            return ['method', name, 'Declares a method without a body.', node.type];
        }
        return ['field', name, 'Declares a field.'];
    }
    if (ts.isParameter(node) && ts.isParameterPropertyDeclaration(node, node.parent)) {
        return ['field', name, 'Declares a constructor parameter property.'];
    }
    if (ts.isCallExpression(node)) {
        const marker = testMarker(node, checker);
        if (marker) return ['method', marker, 'Declares a test or test suite.', undefined, true];
    }
}

function declarations(units, checker) {
    const symbols = [];
    const declared = new Map();
    const ids = new Set();
    for (const unit of units) {
        const {source, file, span} = unit;
        const modulePath = file.path.replace(/\.(?:[cm]?ts|tsx)$/i, '').replaceAll('/', '.');
        const base = path.basename(file.path).replace(/\.(?:[cm]?ts|tsx)$/i, '');
        const occurrences = new Map();
        function add(node, parent, kind, name, signature, summary, test, entry) {
            const count = (occurrences.get(signature) || 0) + 1;
            occurrences.set(signature, count);
            if (count > 1) signature += '@' + count;
            const id = 'ts:' + createHash('sha256').update(file.path + '\0' + kind + '\0' + signature)
                .digest('hex').slice(0, 32);
            if (ids.has(id)) throw new Error('Duplicate symbol ID');
            ids.add(id);
            const symbol = {
                id, kind, name, signature, file: file.path, ...span(node), parent: parent?.id || '',
                test: !!(file.test || test || parent?.test), entry: !!entry, summary,
            };
            if (kind === 'method') symbol.identifier = identifier(node.name, name, span);
            symbols.push(symbol);
            declared.set(node, symbol);
            return symbol;
        }
        const module = add(source, null, 'type', '<module>' + base,
            modulePath.slice(0, -base.length) + '<module>' + base, 'Declares a TypeScript module.');
        function visit(node, owner) {
            const info = declaration(node, checker);
            if (info && info[1] && node.end > node.getStart(source)) {
                const [kind, name, summary, fn, test] = info;
                let parent = owner;
                if (kind === 'type' && parent === module) parent = null;
                if (ts.isParameter(node) && ts.isConstructorDeclaration(node.parent)) {
                    parent = declared.get(node.parent.parent) || parent;
                }
                const container = parent && parent !== module ? parent.signature : modulePath;
                const signature = container + (kind === 'type' ? '.' : '#') + name + (fn ? parameters(fn) : '');
                const statement = ts.isVariableDeclaration(node) ? node.parent.parent : node;
                const exported = modifier(statement, flags.ExportKeyword) || modifier(statement, flags.DefaultKeyword);
                const entry = test || exported || (kind === 'method' && name === 'main');
                owner = add(node, parent, kind, name, signature, summary, test, entry);
                if (fn && fn !== node) declared.set(fn, owner);
            }
            ts.forEachChild(node, child => visit(child, owner));
        }
        ts.forEachChild(source, node => visit(node, module));
    }
    return {symbols, declared};
}

function unwrapped(expr) {
    while (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isTypeAssertionExpression(expr)
        || ts.isNonNullExpression(expr) || ts.isSatisfiesExpression(expr)) expr = expr.expression;
    return expr;
}

function links(units, {checker, resolve, program}, declared, limitations) {
    const sites = [];
    const relations = new Map();
    const nodes = new Map([...declared].reverse().map(([n, s]) => [s.id, n]));
    function symbolAt(expr) {
        if (ts.isPropertyAccessExpression(expr)) expr = expr.name;
        else if (ts.isElementAccessExpression(expr)) expr = expr.argumentExpression;
        let symbol = checker.getSymbolAtLocation(expr);
        if (symbol && symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol);
        return symbol;
    }

    function definitions(symbol) {
        const candidates = symbol?.declarations?.filter(n => declared.has(n)) || [];
        // Overload declarations of one implementation represent the same
        // runtime target. Union members in separate types remain ambiguous.
        const bodies = candidates.filter(n => ts.isFunctionLike(n) && n.body);
        return (bodies.length ? bodies : candidates).map(n => declared.get(n));
    }

    function relation(from, to, kind) {
        if (!from || !to || from === to) return;
        const edge = {from: from.id, to: to.id, kind};
        relations.set(JSON.stringify(edge), edge);
    }

    function hierarchy(node, owner) {
        for (const clause of node.heritageClauses || []) {
            const kind = clause.token === flags.ExtendsKeyword ? 'EXTENDS' : 'IMPLEMENTS';
            for (const parent of clause.types) {
                const symbol = symbolAt(parent.expression);
                const bases = definitions(symbol);
                for (const base of bases) relation(owner, base, kind);
                if (!bases.length) continue;
                const type = checker.getDeclaredTypeOfSymbol(symbol);
                for (const member of node.members) {
                    const method = declared.get(member);
                    if (method?.kind !== 'method' || modifier(member, flags.StaticKeyword)
                        || modifier(member, flags.PrivateKeyword) || ts.isConstructorDeclaration(member)) continue;
                    for (const other of definitions(checker.getPropertyOfType(type, method.name))) {
                        if (other.kind === 'method') relation(method, other, 'OVERRIDES');
                    }
                }
            }
        }
    }

    function dispatchOf(symbol) {
        const member = nodes.get(symbol?.id);
        if (!member?.parent) return 'unknown';
        if (modifier(member, flags.StaticKeyword)) return 'static';
        if (ts.isInterfaceDeclaration(member.parent) || ts.isTypeLiteralNode(member.parent)) return 'interface';
        if (ts.isClassLike(member.parent) && !modifier(member, flags.PrivateKeyword)) return 'virtual';
        return 'direct';
    }

    for (const {source, span} of units) {
        const consumed = new Set();
        function emit(node, owner, op, name, targets, dispatch, token, missing = 'unresolved') {
            const loc = span(node);
            if (loc.startByte >= loc.endByte || loc.startByte < owner.startByte || loc.endByte > owner.endByte) return;
            const candidates = [...new Set(targets.map(t => t.id))];
            sites.push({
                owner: owner.id, target: candidates.length === 1 ? candidates[0] : null,
                name, op, resolution: candidates.length === 1 ? 'resolved' : candidates.length ? 'ambiguous' : missing,
                line: loc.startLine, startByte: loc.startByte, endByte: loc.endByte, dispatch, condition: '', candidates,
                identifier: identifier(token, name, span),
            });
        }
        function moduleLink(specifier, owner) {
            if (!specifier || !ts.isStringLiteralLike(specifier)) return;
            const found = resolve(specifier.text, source.fileName).resolvedModule;
            const target = found && declared.get(program.getSourceFile(found.resolvedFileName));
            if (target) emit(specifier, owner, 'USES_TYPE', target.name, [target], 'module');
            else if (specifier.text.startsWith('.')) limitations.add('ts_unresolved_imports');
            else limitations.add('ts_external_modules_not_indexed');
        }
        function call(node, owner, expression, construct) {
            const expr = unwrapped(expression);
            consumed.add(expr);
            const symbol = symbolAt(expr);
            const name = nameOf(expr);
            const resolved = checker.getResolvedSignature(node)?.declaration;
            const signature = declared.get(resolved);
            let targets = definitions(symbol);
            // A local alias can have its own variable declaration but call a
            // different function. Prefer the checker-proven signature. For
            // union members retain the full set instead of the first match.
            if (signature && (construct || !targets.some(t => t.kind === 'method')
                || (targets.length > 1 && targets.includes(signature)
                    && targets.every(t => t.parent === signature.parent)))) {
                targets = [signature];
            }
            if (!resolved) {
                // An invalid invocation such as calling a namespace import or
                // a numeric constant does not establish a call edge.
                targets = targets.filter(t => t.kind === 'method'
                    || (construct || ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node))
                    && ts.isClassLike(nodes.get(t.id)));
            }
            const superCall = ts.isPropertyAccessExpression(expr) && expr.expression.kind === flags.SuperKeyword;
            const dispatch = construct ? 'constructor' : superCall ? 'direct' : dispatchOf(targets[0]);
            const external = resolved && program.isSourceFileDefaultLibrary(resolved.getSourceFile());
            emit(node, owner, construct ? 'CONSTRUCT' : 'CALL', name || targets[0]?.name || '<call>',
                targets, dispatch, expr, external ? 'external' : 'unresolved');
        }

        function reference(expr, owner) {
            if (consumed.has(expr)) return;
            const parent = expr.parent;
            if (ts.isIdentifier(expr) || ts.isPrivateIdentifier(expr)) {
                if (ts.isDeclarationName(expr) && !ts.isShorthandPropertyAssignment(parent)) return;
                if (ts.isPropertyAccessExpression(parent) && parent.name === expr
                    || ts.isQualifiedName(parent) && parent.right === expr
                    || ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent)
                    || ts.isJsxClosingElement(parent)) return;
            }
            const symbol = ts.isShorthandPropertyAssignment(parent)
                ? checker.getShorthandAssignmentValueSymbol(parent) : symbolAt(expr);
            let targets = definitions(symbol);
            if (!targets.length) return;
            let write = false, read = true;
            if (ts.isBinaryExpression(parent) && parent.left === expr && ts.isAssignmentOperator(parent.operatorToken.kind)) {
                write = true;
                read = parent.operatorToken.kind !== flags.EqualsToken;
            } else if (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) {
                write = parent.operator === flags.PlusPlusToken || parent.operator === flags.MinusMinusToken;
            } else if (ts.isDeleteExpression(parent)) {
                write = true;
                read = false;
            }
            const name = nameOf(expr) || targets[0].name;
            if (write) {
                const assigned = targets.filter(t => !ts.isGetAccessorDeclaration(nodes.get(t.id)));
                if (assigned.length) emit(expr, owner, 'WRITE', name, assigned, 'field');
            }
            if (!read) return;
            targets = targets.filter(t => !ts.isSetAccessorDeclaration(nodes.get(t.id)));
            if (!targets.length) return;
            const op = targets[0].kind === 'type' ? 'USES_TYPE'
                : targets[0].kind === 'method' ? 'REFERENCE' : 'READ';
            if (op === 'REFERENCE') emit(expr, owner, op, name, targets, dispatchOf(targets[0]), expr);
            else emit(expr, owner, op, name, targets, 'declaration');
        }

        function visit(node, enclosing) {
            const owner = declared.get(node) || enclosing;
            if (ts.isClassLike(node) || ts.isInterfaceDeclaration(node)) hierarchy(node, owner);
            if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
                moduleLink(node.moduleSpecifier, owner);
                return;
            }
            if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
                moduleLink(node.moduleReference.expression, owner);
                return;
            }
            if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) moduleLink(node.argument.literal, owner);
            if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
                const callee = node.expression;
                if (callee.kind === flags.ImportKeyword || ts.isIdentifier(callee) && callee.text === 'require') {
                    moduleLink(node.arguments?.[0], owner);
                } else if (!declared.has(node)) {
                    call(node, owner, callee, ts.isNewExpression(node) || callee.kind === flags.SuperKeyword);
                }
            } else if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
                if (!ts.isIdentifier(node.tagName) || !ts.isIntrinsicJsxName(node.tagName.text)) {
                    call(node, owner, node.tagName, false);
                }
            } else if (ts.isTaggedTemplateExpression(node)) {
                call(node, owner, node.tag, false);
            } else if (ts.isQualifiedName(node) || ts.isIdentifier(node) || ts.isPrivateIdentifier(node)
                || ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
                reference(node, owner);
            }
            ts.forEachChild(node, child => visit(child, owner));
        }
        visit(source, declared.get(source));
    }
    return {sites, relations: [...relations.values()]};
}

function analyze({files, configs = {}}) {
    // The engine adds static_analysis_only once to the combined graph.
    const limitations = new Set();
    const compiler = compile(files, configs, limitations);
    const units = files.filter(file => file.text.length > 0).map(file => {
        const source = compiler.program.getSourceFile(projectPath(file.path));
        return {file, source, span: positions(source)};
    });
    const {symbols, declared} = declarations(units, compiler.checker);
    const {sites, relations} = links(units, compiler, declared, limitations);
    return {symbols, sites, relations, limitations: [...limitations].sort()};
}

if (require.main === module) {
    try {
        const request = JSON.parse(fs.readFileSync(0, 'utf8'));
        process.stdout.write(JSON.stringify(analyze(request)) + '\n');
    } catch {
        // Project diagnostics can include arbitrary source fragments.
        process.stderr.write('TypeScript analysis failed.\n');
        process.exitCode = 1;
    }
}

module.exports = {analyze};
