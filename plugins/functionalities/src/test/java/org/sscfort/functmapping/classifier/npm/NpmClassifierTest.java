package org.sscfort.functmapping.classifier.npm;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.internal.source.SourceClassifierTestSupport;
import java.io.File;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NpmClassifierTest extends SourceClassifierTestSupport {
    private final NpmClassifier analyser = new NpmClassifier();

    @Override protected Set<FunctionalityMapping> analyseFile(File file) {
        return analyser.analyse(file);
    }

    @Test void javascriptEsmAndCommonJsAliases() throws Exception {
        var result = analyse("entry.mjs", """
                import fs, { promises as fsp } from 'node:fs';
                import { readFileSync as read } from 'fs';
                const { execFile: execute } = require('node:child_process');
                export async function load(path) {
                    read(path);
                    await fsp.writeFile(path, 'value');
                    execute('never-executed');
                }
                """);
        assertEquals(Set.of(FILESYSTEM_READ, FILESYSTEM_WRITE, PROCESS_OS), categories(result));
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("fs::readFileSync") && f.reason().contains("entry.mjs::load")));
    }

    @Test void javascriptNamespaceAndComputedMembers() throws Exception {
        var result = analyse("namespace.js", """
                import * as fs from 'node:fs/promises';
                const read = fs['readFile'];
                read('example');
                const io = require('fs').promises;
                io.readFile('example');
                """);
        assertEquals(Set.of(FILESYSTEM_READ), categories(result));
        assertEquals(2, result.size());
    }

    @Test void javascriptAwaitImportAndDynamicModuleCalls() throws Exception {
        var known = analyse("imports.mjs", "const fs = await import('node:fs/promises');\nawait fs.readFile('x');\n");
        assertEquals(Set.of(FILESYSTEM_READ), categories(known));
        var dynamic = analyse("dynamic.js", "function load(name) { return require(name); }\n");
        assertEquals(Set.of(REFLECTION_DYNAMIC_LOADING), categories(dynamic));
        assertTrue(analyse("dependency.js", "const dependency = require('third-party');\n").isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "const fs = require('fs'); function f(fs) { fs.readFile('x'); }",
            "const fs = require('fs'); let other = fs; other = unknown; other.readFile('x');",
            "function require(name) { return {}; } const fs = require('fs'); fs.readFile('x');",
            "const fs = require('./fs'); fs.readFile('x');",
            "import fs from 'third-party'; fs.readFile('x');",
            "function f(JSON) { JSON.parse('x'); }",
            "function fetch(url) {} fetch('https://example.test');",
            "const fs = require('fs'); fs.readFile = function() {}; fs.readFile('x');",
            "let fs = require('fs'); function replace() { fs = unknown; } function f() { fs.readFile('x'); }",
            "function f() { { let require = unknown; var fs = require('fs'); } fs.readFile('x'); }"
    })
    void javascriptSuppressesShadowingRebindingAndThirdPartyCalls(String code) throws Exception {
        assertTrue(analyse("shadow.js", code).isEmpty());
    }

    @Test void javascriptBlockShadowingDoesNotEraseOuterBinding() throws Exception {
        var result = analyse("blocks.js", "const fs = require('fs'); { let fs = unknown; fs.readFile('x'); } fs.readFile('x');");
        assertEquals(Set.of(FILESYSTEM_READ), categories(result));
        assertEquals(1, result.size());
    }

    @Test void javascriptJsonV8AndMemoryOnlyOperations() throws Exception {
        var result = analyse("formats.js", """
                const { serialize } = require('node:v8');
                const { gzipSync } = require('node:zlib');
                JSON.parse('{}');
                JSON.stringify({});
                serialize({});
                gzipSync(Buffer.from('value'));
                """);
        assertEquals(Set.of(STRUCTURED_DATA, SERIALIZATION, BINARY_ARCHIVES), categories(result));
    }

    @Test void javascriptNetworkProcessAndBrowserApis() throws Exception {
        var result = analyse("apis.js", """
                import { request } from 'node:https';
                const { spawn } = require('child_process');
                request('https://example.test');
                fetch('https://example.test');
                spawn('never-executed');
                document.createElement('div');
                localStorage.getItem('key');
                crypto.subtle.digest('SHA-256', new Uint8Array());
                """);
        assertEquals(Set.of(NETWORK_CLIENT, PROCESS_OS, UI_RENDERING_TEMPLATES, PERSISTENCE_CACHING, CRYPTOGRAPHY), categories(result));
    }

    @Test void javascriptConstructorReceiverInference() throws Exception {
        var result = analyse("receivers.js", """
                const net = require('node:net');
                const socket = new net.Socket();
                socket.connect(80, 'example.test');
                const events = require('node:events');
                const emitter = new events.EventEmitter();
                emitter.on('event', () => {});
                const text = 'example';
                text.split(',');
                """);
        assertEquals(Set.of(NETWORK_CLIENT, APPLICATION_COMPOSITION, TEXT_PROCESSING), categories(result));
    }

    @Test void javascriptNoInferenceFromUnrelatedMethodsOrPropertyReads() throws Exception {
        assertTrue(analyse("unknown.js", "function f(object) { object.readFile('x'); object.parse('x'); } const mode = process.env.MODE;").isEmpty());
    }

    @Test void javascriptNodeTestAndAssertCallableExports() throws Exception {
        var result = analyse("test.cjs", """
                const assert = require('node:assert/strict');
                const test = require('node:test');
                test('example', () => assert(true));
                """);
        assertEquals(Set.of(TESTING_VERIFICATION), categories(result));
        assertEquals(2, result.size());
        assertTrue(analyse("thirdparty-test.js", "const test = require('test'); test('x', () => {});").isEmpty());
    }

    @Test void javascriptIgnoresCommentsRegexAndTemplateTextButVisitsInterpolations() throws Exception {
        var result = analyse("text.js", """
                // JSON.parse('{}')
                const text = 'JSON.parse("{}")';
                const regex = /JSON.parse\\(x\\)/;
                const template = `JSON.parse('{}')`;
                const evaluated = `${JSON.parse('{}')}`;
                """);
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertEquals(1, result.size());
    }

    @Test void javascriptJsxAndEnclosingArrowAndClassMethods() throws Exception {
        var result = analyse("component.jsx", "const parse = (text) => JSON.parse(text); class Parser { decode(text) { return JSON.parse(text); } } const view = <div>{JSON.stringify({})}</div>;");
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertEquals(3, result.size());
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("component.jsx::parse")));
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("Parser.decode")));
    }

    @ParameterizedTest
    @CsvSource({"r,true,false", "w,false,true", "r+,true,true", "a+,true,true", "wx,false,true"})
    void javascriptOpenFlags(String mode, boolean read, boolean write) throws Exception {
        var result = categories(analyse("flags.js", "const fs = require('node:fs'); const flags = '" + mode + "'; fs.openSync('x', flags);"));
        assertEquals(read, result.contains(FILESYSTEM_READ));
        assertEquals(write, result.contains(FILESYSTEM_WRITE));
    }

    @Test void javascriptUnicodePreservesColumns() throws Exception {
        var result = analyse("unicode.js", "const text = '😀é'; JSON.parse('{}');");
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertTrue(result.iterator().next().reason().contains("column 20"));
    }

    @Test void javascriptUnknownSpreadDoesNotAssumeReadMode() throws Exception {
        assertTrue(analyse("spread.js", "const fs = require('fs'); function f(args) { fs.openSync(...args); }").isEmpty());
    }

    @Test void javascriptMalformedSourceFailsExplicitly() throws Exception {
        assertThrows(UncheckedIOException.class, () -> analyse("invalid.js", "function broken( {"));
    }

}
