package org.sscfort.functmapping.classifier.internal.source;

import org.sscfort.functmapping.classifier.FunctionalityCategory;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.CallsiteEvidence;
import org.sscfort.functmapping.classifier.internal.CallsitePatterns;
import org.sscfort.functmapping.classifier.internal.PackageSources;
import static org.sscfort.functmapping.classifier.internal.Findings.ordered;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.treesitter.TSLanguage;
import org.treesitter.TSInputEncoding;
import org.treesitter.TSNode;
import org.treesitter.TSParser;

/** Flat callsite matching over parsed syntax and conservative lexical import/receiver bindings. */
public final class SourceCallsiteAnalyser {
    public static Set<FunctionalityMapping> analyse(PackageSources.Contents contents, SourceLanguage language) throws IOException {
        var units = contents.units().stream().filter(unit -> unit.language() == language.language()).toList();
        if (units.isEmpty()) return Set.of();
        Set<FunctionalityMapping> findings = new LinkedHashSet<>();
        try (var parser = new TSParser()) {
            TSLanguage grammar = language.grammar().get();
            for (var unit : units) {
                boolean py = unit.language() == PackageSources.Language.PYTHON;
                if (!parser.setLanguage(grammar)) throw new IOException("Incompatible source grammar for " + unit.name());
                byte[] bytes = unit.text().getBytes(StandardCharsets.UTF_8);
                try (var tree = parser.parse(new byte[8192], null, (buffer, offset, point) -> {
                    int length = Math.min(buffer.length, bytes.length - offset);
                    if (length <= 0) return 0;
                    System.arraycopy(bytes, offset, buffer, 0, length);
                    return length;
                }, TSInputEncoding.TSInputEncodingUTF8)) {
                    if (tree == null) throw new IOException("Parser failed for " + unit.name());
                    TSNode root = tree.getRootNode();
                    if (root.hasError()) throw new IOException("Invalid " + (py ? "Python" : "JavaScript") + " syntax in " + unit.name());
                    new Document(unit, bytes, contents.pythonModules(), findings, language).run(root);
                }
            }
        }
        return ordered(findings);
    }

    private record Value(String target, String literal, String kind) {
        static final Value UNKNOWN = new Value(null, null, "unknown");
        static Value symbol(String target) { return target == null ? UNKNOWN : new Value(target, null, "symbol"); }
        static Value instance(String target) { return new Value(target, null, "instance"); }
    }
    private record Definition(TSNode expression, Scope scope, String projection, Value value) {}
    private static final class Scope {
        final Scope parent;
        final String label;
        final boolean function;
        final boolean classScope;
        final Map<String, List<Definition>> definitions = new HashMap<>();
        final Set<String> globals = new HashSet<>();
        final Set<String> nonlocals = new HashSet<>();
        final Set<String> wildcardImports = new HashSet<>();
        Scope(Scope parent, String label, boolean function, boolean classScope) {
            this.parent = parent; this.label = label; this.function = function; this.classScope = classScope;
        }
    }
    private record ScopeName(Scope scope, String name) {}
    private record Mutation(TSNode target, Scope scope) {}
    private record Assignment(TSNode left, TSNode right, Scope scope) {}

    private static final class Document {
        final PackageSources.Unit unit;
        final byte[] bytes;
        final boolean py;
        final SourceLanguage language;
        final Set<String> localModules;
        final Set<FunctionalityMapping> findings;
        final Map<TSNode, Scope> scopes = new HashMap<>();
        final Map<ScopeName, Value> values = new HashMap<>();
        final Set<ScopeName> resolving = new HashSet<>();
        final List<Mutation> mutations = new ArrayList<>();
        final List<Assignment> assignments = new ArrayList<>();
        final Set<String> changedPaths = new HashSet<>();
        Document(PackageSources.Unit unit, byte[] bytes, Set<String> modules, Set<FunctionalityMapping> findings, SourceLanguage language) {
            this.unit = unit; this.bytes = bytes; py = unit.language() == PackageSources.Language.PYTHON;
            localModules = modules; this.findings = findings; this.language = language;
        }
        void run(TSNode root) throws IOException {
            Scope module = new Scope(null, "<module>", false, false);
            collect(root, module, 0, true);
            for (Assignment assignment : assignments) {
                Scope target = assignment.scope;
                if (type(assignment.left, "identifier")) {
                    String name = text(assignment.left);
                    while (target.parent != null && !target.definitions.containsKey(name)) target = target.parent;
                }
                bind(assignment.left, assignment.right, target, "", 0);
            }
            for (Mutation mutation : mutations) {
                Value value = expression(mutation.target, mutation.scope, 0);
                if (value.target != null) changedPaths.add(value.target);
            }
            visit(root, module, 0);
        }
        String text(TSNode node) {
            return node == null || node.isNull() ? "" : new String(bytes, node.getStartByte(), node.getEndByte() - node.getStartByte(), StandardCharsets.UTF_8);
        }
        TSNode field(TSNode node, String name) {
            if (node == null || node.isNull()) return null;
            TSNode child = node.getChildByFieldName(name);
            return child.isNull() ? null : child;
        }
        List<TSNode> children(TSNode node) {
            var result = new ArrayList<TSNode>();
            for (int i = 0; i < node.getNamedChildCount(); i++) result.add(node.getNamedChild(i));
            return result;
        }
        boolean type(TSNode node, String... types) {
            if (node == null) return false;
            for (String type : types) if (node.getType().equals(type)) return true;
            return false;
        }
        void guard(int depth) throws IOException { if (depth > 1024) throw new IOException("Source nesting limit exceeded in " + unit.name()); }
        Scope bindingScope(Scope scope, String name) {
            if (scope.globals.contains(name)) { while (scope.parent != null) scope = scope.parent; }
            else if (scope.nonlocals.contains(name)) {
                scope = scope.parent;
                while (scope.parent != null && !scope.function) scope = scope.parent;
            }
            return scope;
        }
        void define(Scope scope, String name, Definition definition) {
            if (name.isEmpty()) return;
            scope = bindingScope(scope, name);
            scope.definitions.computeIfAbsent(name, ignored -> new ArrayList<>()).add(definition);
        }
        void unknown(Scope scope, String name) { define(scope, name, new Definition(null, scope, "", Value.UNKNOWN)); }
        void symbol(Scope scope, String name, String target) { define(scope, name, new Definition(null, scope, "", Value.symbol(target))); }
        void bind(TSNode pattern, TSNode expression, Scope scope, String projection, int depth) throws IOException {
            if (pattern == null) return;
            guard(depth);
            String kind = pattern.getType();
            if (type(pattern, "identifier", "shorthand_property_identifier_pattern")) {
                String suffix = kind.equals("shorthand_property_identifier_pattern") ? projection + "." + text(pattern) : projection;
                define(scope, text(pattern), new Definition(expression, scope, suffix, null));
            } else if (Set.of("as_pattern_target", "parenthesized_expression").contains(kind)) {
                for (TSNode child : children(pattern)) bind(child, expression, scope, projection, depth + 1);
            } else if (kind.equals("object_pattern")) {
                for (TSNode child : children(pattern)) {
                    if (child.getType().equals("pair_pattern")) {
                        bind(field(child, "value"), expression, scope, projection + "." + text(field(child, "key")), depth + 1);
                    } else bind(child, expression, scope, projection, depth + 1);
                }
            } else if (type(pattern, "default_parameter", "typed_parameter", "typed_default_parameter", "assignment_pattern", "optional_parameter", "required_parameter")) {
                TSNode name = field(pattern, "name");
                if (name == null) name = field(pattern, "left");
                if (name == null && pattern.getNamedChildCount() > 0) name = pattern.getNamedChild(0);
                bind(name, null, scope, "", depth + 1);
            } else if (type(pattern, "attribute", "member_expression", "subscript", "subscript_expression")) {
                mutations.add(new Mutation(pattern, scope));
            } else {
                for (TSNode child : children(pattern)) bind(child, null, scope, "", depth + 1);
            }
        }
        boolean function(TSNode node) {
            return type(node, "function_definition", "lambda", "function_declaration", "generator_function_declaration",
                    "function_expression", "generator_function", "arrow_function", "method_definition");
        }
        boolean classNode(TSNode node) { return type(node, "class_definition", "class_declaration", "class"); }
        String scopeLabel(TSNode node, Scope parent) {
            TSNode name = field(node, "name");
            String own = name == null ? "<lambda>@" + (node.getStartPoint().getRow() + 1) : text(name);
            if (!py && name == null && node.getParent() != null) {
                TSNode owner = node.getParent();
                if (type(owner, "variable_declarator")) own = text(field(owner, "name"));
            }
            return parent.label.equals("<module>") ? own : parent.label + "." + own;
        }
        void directives(TSNode node, Scope scope, int depth) throws IOException {
            guard(depth);
            if (type(node, "global_statement", "nonlocal_statement")) {
                for (TSNode name : children(node)) (node.getType().equals("global_statement") ? scope.globals : scope.nonlocals).add(text(name));
            } else for (TSNode child : children(node)) if (!function(child) && !classNode(child)) directives(child, scope, depth + 1);
        }
        void collect(TSNode node, Scope current, int depth, boolean root) throws IOException {
            guard(depth);
            boolean function = function(node);
            boolean cls = classNode(node);
            if (!root && (function || cls)) {
                TSNode name = field(node, "name");
                if (name != null && !type(node, "method_definition", "function_expression", "generator_function")) unknown(current, text(name));
                current = new Scope(current, scopeLabel(node, current), function, cls);
                if (py && function) directives(node, current, depth + 1);
                TSNode parameters = field(node, "parameters");
                if (parameters == null) parameters = field(node, "parameter");
                bind(parameters, null, current, "", depth + 1);
                if (!py && name != null && type(node, "function_expression", "generator_function")) unknown(current, text(name));
            } else if (!py && !root && type(node, "statement_block", "catch_clause")) {
                current = new Scope(current, current.label, false, false);
                if (type(node, "catch_clause")) bind(field(node, "parameter"), null, current, "", depth + 1);
            }
            scopes.put(node, current);
            if (type(node, "import_statement", "import_from_statement", "future_import_statement")) imports(node, current);
            if (py && type(node, "assignment", "augmented_assignment", "named_expression")) {
                bind(field(node, "left") == null ? field(node, "name") : field(node, "left"),
                        node.getType().equals("augmented_assignment") ? null : field(node, "right") == null ? field(node, "value") : field(node, "right"), current, "", depth + 1);
            }
            if (!py && node.getType().equals("variable_declarator")) {
                Scope target = current;
                if (node.getParent().getType().equals("variable_declaration")) while (target.parent != null && !target.function) target = target.parent;
                bind(field(node, "name"), field(node, "value"), target, "", depth + 1);
            }
            if (!py && type(node, "assignment_expression", "augmented_assignment_expression")) {
                assignments.add(new Assignment(field(node, "left"), node.getType().equals("assignment_expression") ? field(node, "right") : null, current));
            }
            if (py && type(node, "for_statement", "for_in_clause")) bind(field(node, "left"), null, current, "", depth + 1);
            if (py && node.getType().equals("with_item")) {
                TSNode value = field(node, "value");
                if (type(value, "as_pattern") && value.getNamedChildCount() > 0) bind(field(value, "alias"), value.getNamedChild(0), current, "", depth + 1);
            }
            if (!py && node.getType().equals("update_expression")) assignments.add(new Assignment(field(node, "argument"), null, current));
            if (!py && node.getType().equals("for_in_statement")) bind(field(node, "left"), null, current, "", depth + 1);
            if (py && node.getType().equals("as_pattern") && node.getParent().getType().equals("except_clause")) bind(field(node, "alias"), null, current, "", depth + 1);
            for (TSNode child : children(node)) collect(child, current, depth + 1, false);
        }
        void imports(TSNode node, Scope scope) {
            if (py) {
                boolean from = !node.getType().equals("import_statement");
                String module = text(field(node, "module_name"));
                for (int i = 0; i < node.getNamedChildCount(); i++) {
                    TSNode child = node.getNamedChild(i);
                    if (child.getType().equals("wildcard_import")) { scope.wildcardImports.add(module); continue; }
                    if (!"name".equals(node.getFieldNameForNamedChild(i))) continue;
                    TSNode original = field(child, "name");
                    String imported = original == null ? text(child) : text(original);
                    String alias = text(field(child, "alias"));
                    String target = from ? module + "." + imported : imported;
                    String name = alias.isEmpty() ? from ? imported : imported.split("\\.")[0] : alias;
                    if (!from && alias.isEmpty()) target = imported.split("\\.")[0];
                    symbol(scope, name, pythonModule(target) ? target : null);
                }
            } else {
                String module = string(field(node, "source"));
                String target = javascriptModule(module);
                for (TSNode clause : children(node)) {
                    if (!clause.getType().equals("import_clause")) continue;
                    for (TSNode imported : children(clause)) {
                        if (imported.getType().equals("identifier")) symbol(scope, text(imported), target);
                        else if (imported.getType().equals("namespace_import")) {
                            for (TSNode name : children(imported)) if (name.getType().equals("identifier")) symbol(scope, text(name), target);
                        } else if (imported.getType().equals("named_imports")) {
                            for (TSNode specifier : children(imported)) {
                                String name = text(field(specifier, "name"));
                                String alias = text(field(specifier, "alias"));
                                symbol(scope, alias.isEmpty() ? name : alias, target == null ? null : target + "." + name);
                            }
                        }
                    }
                }
            }
        }
        boolean pythonModule(String name) {
            if (name == null || name.startsWith(".")) return false;
            String root = name.split("\\.")[0];
            return language.modules().contains(root) && !localModules.contains(root);
        }
        String javascriptModule(String name) {
            if (name == null) return null;
            boolean prefix = name.startsWith("node:");
            if (prefix) name = name.substring(5);
            // Node's test APIs require the node: prefix; bare "test" can be a third-party package.
            if (!prefix && (name.equals("test") || name.startsWith("test/"))) return null;
            return language.modules().contains(name) ? name : null;
        }
        Value lookup(Scope scope, String name, int depth) {
            if (depth > 100) return Value.UNKNOWN;
            Scope actual = bindingScope(scope, name);
            if (actual != scope) return lookup(actual, name, depth + 1);
            ScopeName key = new ScopeName(scope, name);
            if (values.containsKey(key)) return values.get(key);
            List<Definition> definitions = scope.definitions.get(name);
            if (definitions != null) {
                if (!resolving.add(key)) return Value.UNKNOWN;
                Value result = null;
                for (Definition definition : definitions) {
                    Value value = definition.value != null ? definition.value : expression(definition.expression, scopes.getOrDefault(definition.expression, definition.scope), depth + 1);
                    if (!definition.projection.isEmpty()) value = value.target == null ? Value.UNKNOWN : Value.symbol(value.target + definition.projection);
                    if (result == null) result = value;
                    else if (!result.equals(value)) { result = Value.UNKNOWN; break; }
                }
                resolving.remove(key);
                values.put(key, result == null ? Value.UNKNOWN : result);
                return values.get(key);
            }
            if (!scope.wildcardImports.isEmpty()) return Value.UNKNOWN;
            Scope parent = scope.parent;
            if (py && scope.function) while (parent != null && parent.classScope) parent = parent.parent;
            if (parent != null) return lookup(parent, name, depth + 1);
            if (py && language.builtins().contains(name)) return Value.symbol("builtins." + name);
            if (!py && language.globals().contains(name)) {
                if (name.equals("process") || name.equals("console") || name.equals("Buffer")) return Value.symbol(name);
                return Value.symbol("global." + name);
            }
            if (!py && Set.of("globalThis", "window", "self", "global").contains(name)) return Value.symbol("global");
            return Value.UNKNOWN;
        }
        Value expression(TSNode node, Scope scope, int depth) {
            if (node == null || depth > 100) return Value.UNKNOWN;
            String type = node.getType();
            if (type.equals("identifier") || type.equals("shorthand_property_identifier")) return lookup(scope, text(node), depth + 1);
            if (type(node, "attribute", "member_expression")) {
                Value object = expression(field(node, "object"), scope, depth + 1);
                TSNode property = field(node, py ? "attribute" : "property");
                return object.target == null || property == null ? Value.UNKNOWN : Value.symbol(object.target + "." + text(property));
            }
            if (type(node, "subscript_expression", "subscript")) {
                TSNode object = field(node, py ? "value" : "object");
                Value base = expression(object, scope, depth + 1);
                String key = string(field(node, py ? "subscript" : "index"));
                return base.target == null || key == null ? Value.UNKNOWN : Value.symbol(base.target + "." + key);
            }
            if (type(node, "await", "await_expression", "parenthesized_expression")) {
                return node.getNamedChildCount() == 1 ? expression(node.getNamedChild(0), scope, depth + 1) : Value.UNKNOWN;
            }
            if (type(node, "string", "concatenated_string", "template_string")) {
                String raw = text(node).toLowerCase(java.util.Locale.ROOT);
                boolean byteString = py && raw.matches("(?s)^[rub]*b[rub]*[\"'].*");
                return new Value(py ? byteString ? "builtins.bytes" : "builtins.str" : "String", string(node), byteString ? "bytes" : "string");
            }
            if (type(node, "integer", "float", "number")) return new Value(py ? "builtins.int" : "Number", text(node), "number");
            if (type(node, "list", "tuple", "array")) return Value.instance(py ? "builtins." + type : "Array");
            if (type(node, "dictionary", "object")) return Value.instance(py ? "builtins.dict" : "Object");
            if (type.equals("regex")) return Value.instance("RegExp");
            if (type(node, "call", "call_expression", "new_expression")) {
                TSNode callee = field(node, type.equals("new_expression") ? "constructor" : "function");
                Value function = !py && type(callee, "import") ? Value.symbol("global.import") : expression(callee, scope, depth + 1);
                List<TSNode> arguments = arguments(node);
                if (!py && Set.of("global.require", "global.import").contains(function.target == null ? "" : function.target)) {
                    String module = arguments.isEmpty() ? null : string(arguments.get(0));
                    return Value.symbol(javascriptModule(module));
                }
                if (py && Set.of("importlib.import_module", "builtins.__import__").contains(function.target == null ? "" : function.target)) {
                    String module = arguments.isEmpty() ? null : string(arguments.get(0));
                    if (module != null && function.target.equals("builtins.__import__")) module = module.split("\\.")[0];
                    return Value.symbol(pythonModule(module) ? module : null);
                }
                if (function.target == null) return Value.UNKNOWN;
                if (!py && function.target.equals("events")) return Value.instance("events.EventEmitter");
                if (py && function.target.matches("pathlib\\.(?:Path|PosixPath|WindowsPath)\\.open")) return Value.instance("io.file");
                String result = language.factories().get(function.target);
                if (result != null) return result.equals("global.require") ? Value.symbol(result) : Value.instance(result);
                if (py && language.classes().contains(function.target)) return Value.instance(function.target);
                if (!py && function.target != null && function.target.startsWith("global.") && language.globals().contains(function.target.substring(7))) return Value.instance(function.target.substring(7));
                if (!py && function.target != null && language.classes().contains(function.target)) return Value.instance(function.target);
                if (py && function.target != null && Set.of("builtins.str", "builtins.bytes", "builtins.bytearray", "builtins.list", "builtins.dict", "builtins.set", "builtins.tuple").contains(function.target)) return Value.instance(function.target);
            }
            return Value.UNKNOWN;
        }
        List<TSNode> arguments(TSNode call) {
            TSNode arguments = field(call, "arguments");
            return arguments == null ? List.of() : children(arguments);
        }
        TSNode argument(TSNode call, int position, String keyword) {
            int index = 0;
            TSNode selected = null;
            for (TSNode argument : arguments(call)) {
                if (argument.getType().equals("keyword_argument")) {
                    if (text(field(argument, "name")).equals(keyword)) return field(argument, "value");
                } else if (index++ == position) selected = argument;
            }
            return selected;
        }
        String string(TSNode node) {
            if (node == null) return null;
            String raw = text(node);
            if (type(node, "concatenated_string")) return null;
            if (!type(node, "string", "template_string")) return null;
            for (TSNode child : children(node)) if (type(child, "interpolation", "template_substitution")) return null;
            int quote = 0;
            while (quote < raw.length() && raw.charAt(quote) != '\'' && raw.charAt(quote) != '"' && raw.charAt(quote) != '`') quote++;
            if (quote >= raw.length()) return null;
            String prefix = raw.substring(0, quote).toLowerCase(java.util.Locale.ROOT);
            if (prefix.contains("b") || prefix.contains("f")) return null;
            char delimiter = raw.charAt(quote);
            int length = raw.startsWith("\"\"\"", quote) || raw.startsWith("'''", quote) ? 3 : 1;
            if (raw.length() < quote + length * 2 || raw.charAt(raw.length() - 1) != delimiter) return null;
            String value = raw.substring(quote + length, raw.length() - length);
            return value.contains("\\") && !prefix.contains("r") ? null : value;
        }
        boolean changed(String target) {
            return changedPaths.stream().anyMatch(path -> target.equals(path) || target.startsWith(path + "."));
        }
        void visit(TSNode node, Scope parent, int depth) throws IOException {
            guard(depth);
            Scope scope = scopes.getOrDefault(node, parent);
            if (type(node, "call", "call_expression", "new_expression")) {
                TSNode callee = field(node, node.getType().equals("new_expression") ? "constructor" : "function");
                Value value = !py && type(callee, "import") ? Value.symbol("global.import") : expression(callee, scope, 0);
                if (value.target != null && !changed(value.target)) call(node, callee, value.target, scope);
            }
            for (TSNode child : children(node)) visit(child, scope, depth + 1);
        }
        void call(TSNode call, TSNode callee, String target, Scope scope) {
            if (!py && Set.of("assert", "assert/strict").contains(target)) target += ".ok";
            if (!py && target.equals("test")) target = "test.test";
            if (!py && target.equals("events")) target = "events.EventEmitter";
            String descriptor = "source";
            if (!py && Set.of("global.require", "global.import").contains(target)) {
                if (!arguments(call).isEmpty() && string(arguments(call).get(0)) != null) return;
                descriptor = "dynamic";
            }
            if (target.equals("global.fetch") || target.equals("urllib.request.urlopen")) {
                TSNode argument = argument(call, 0, "url");
                Value url = expression(argument, scope, 0);
                if (url.literal != null && url.literal.matches("(?is)^(?:file|data|blob):.*")) return;
            }
            int split = target.lastIndexOf('.');
            if (split < 0) return;
            var matches = new LinkedHashSet<CallsitePatterns.Match>(language.patterns()
                    .match(target.substring(0, split), target.substring(split + 1), descriptor));
            for (var match : matches) emit(match.category(), match.detail(), target, call, callee, scope);
            if (py && (Set.of("builtins.open", "io.open").contains(target) || target.matches("pathlib\\.(?:Path|PosixPath|WindowsPath)\\.open"))) {
                Value file = expression(argument(call, 0, "file"), scope, 0);
                if (file.kind.equals("number") && !target.startsWith("pathlib.")) return;
                Value receiver = expression(field(callee, "object"), scope, 0);
                int modePosition = target.startsWith("pathlib.") && receiver.kind.equals("instance") ? 0 : 1;
                TSNode modeNode = argument(call, modePosition, "mode");
                Value modeValue = expression(modeNode, scope, 0);
                boolean spread = arguments(call).stream().anyMatch(arg -> type(arg, "dictionary_splat", "list_splat", "spread_element"));
                String mode = modeNode == null && !spread ? "r" : modeValue.literal;
                if (mode != null && mode.matches("(?:[rwax][bt]?\\+?|[rwax]\\+[bt])")) {
                    if (mode.charAt(0) == 'r' || mode.contains("+")) emit(FunctionalityCategory.FILESYSTEM_READ,
                            "File open mode `" + mode + "` permits content reads; opening does not prove an actual read.", target, call, callee, scope);
                    if (mode.charAt(0) != 'r' || mode.contains("+")) emit(FunctionalityCategory.FILESYSTEM_WRITE,
                            "File open mode `" + mode + "` permits writing/creation/truncation, subject to that mode's conditions.", target, call, callee, scope);
                }
            }
            if (!py && target.matches("fs(?:/promises|\\.promises)?\\.open(?:Sync)?")) {
                TSNode modeNode = argument(call, 1, "flags");
                boolean spread = arguments(call).stream().anyMatch(arg -> type(arg, "spread_element"));
                String mode = modeNode == null && !spread ? "r" : expression(modeNode, scope, 0).literal;
                if (Set.of("r", "r+", "rs", "rs+", "sr", "sr+", "w", "wx", "w+", "wx+", "a", "ax", "a+", "ax+", "as", "as+").contains(mode == null ? "" : mode)) {
                    if (mode.startsWith("r") || mode.startsWith("sr") || mode.contains("+")) emit(FunctionalityCategory.FILESYSTEM_READ,
                            "File open flag `" + mode + "` permits content reads; opening does not establish an actual read.", target, call, callee, scope);
                    if (mode.startsWith("w") || mode.startsWith("a") || mode.contains("+")) emit(FunctionalityCategory.FILESYSTEM_WRITE,
                            "File open flag `" + mode + "` permits filesystem content/creation/truncation mutation.", target, call, callee, scope);
                }
            }
        }
        void emit(FunctionalityCategory category, String detail, String target, TSNode call, TSNode callee, Scope scope) {
            int dot = target.lastIndexOf('.');
            String api = target.substring(0, dot) + "::" + target.substring(dot + 1);
            int start = call.getStartByte();
            int lineStart = start;
            while (lineStart > 0 && bytes[lineStart - 1] != '\n') lineStart--;
            String before = new String(bytes, lineStart, start - lineStart, StandardCharsets.UTF_8);
            int column = before.codePointCount(0, before.length()) + 1;
            String reason = category.label() + " " + (py ? "Python" : "JavaScript") + " callsite " + code(api)
                    + " found in " + code(unit.name() + "::" + scope.label) + ", line " + (call.getStartPoint().getRow() + 1)
                    + ", column " + column + ". Source callee: " + code(text(callee)) + ". " + detail
                    + " Static lexical/constructor binding; runtime monkey-patching and reachability remain unassessed.";
            findings.add(new FunctionalityMapping(category, reason, new CallsiteEvidence(py ? "Python" : "JavaScript",
                    api, scope.label, unit.name(), call.getStartPoint().getRow() + 1, column, null, "callsite",
                    null, null, text(callee), detail,
                    "Static lexical/constructor binding; runtime monkey-patching and reachability remain unassessed.")));
        }
        String code(String value) {
            String delimiter = "`";
            while (value.contains(delimiter)) delimiter += "`";
            String padding = value.startsWith("`") || value.endsWith("`") ? " " : "";
            return delimiter + padding + value.replace('\n', ' ').replace('\r', ' ') + padding + delimiter;
        }
    }
}
