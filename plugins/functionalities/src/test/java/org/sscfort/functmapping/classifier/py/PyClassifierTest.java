package org.sscfort.functmapping.classifier.py;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.internal.source.SourceClassifierTestSupport;
import java.io.File;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PyClassifierTest extends SourceClassifierTestSupport {
    private final PyClassifier analyser = new PyClassifier();

    @Override protected Set<FunctionalityMapping> analyseFile(File file) {
        return analyser.analyse(file);
    }

    @Test void pythonImportAliasesAndJsonSerializationBoundary() throws Exception {
        var result = analyse("example.py", """
                import json as j
                from pickle import dumps as pack
                class Parser:
                    def parse(self, text):
                        value = j.loads(text)
                        return pack(value)
                """);
        assertEquals(Set.of(STRUCTURED_DATA, SERIALIZATION), categories(result));
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("`json::loads`") && f.reason().contains("Parser.parse") && f.reason().contains("line 5")));
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("`pickle::dumps`")));
    }

    @ParameterizedTest
    @CsvSource({"r,true,false", "rb,true,false", "w,false,true", "a,false,true", "x,false,true", "r+,true,true", "w+b,true,true", "rb+,true,true"})
    void pythonOpenModes(String mode, boolean read, boolean write) throws Exception {
        var result = categories(analyse("mode.py", "mode = '" + mode + "'\nfile = open('example', mode=mode)\n"));
        assertEquals(read, result.contains(FILESYSTEM_READ));
        assertEquals(write, result.contains(FILESYSTEM_WRITE));
    }

    @Test void pythonUnknownOpenModeAndDescriptorAreNotAssumed() throws Exception {
        assertTrue(analyse("unknown.py", "def f(mode):\n    return open('example', mode)\n").isEmpty());
        assertTrue(analyse("descriptor.py", "open(0, 'r')\n").isEmpty());
    }

    @Test void pythonPathAndContextManagerReceivers() throws Exception {
        var result = analyse("paths.py", """
                from pathlib import Path as P
                def access(mode):
                    p = P('example')
                    p.read_text()
                    p.write_text('value')
                    with open('example', mode) as handle:
                        handle.read()
                """);
        assertEquals(Set.of(FILESYSTEM_READ, FILESYSTEM_WRITE), categories(result));
        assertTrue(result.stream().anyMatch(f -> f.reason().contains("io.file::read")));
    }

    @Test void pythonPathsMetadataAndInMemoryStreams() throws Exception {
        var metadata = analyse("metadata.py", "from pathlib import Path\np = Path('x')\np.exists()\np.iterdir()\n");
        assertEquals(Set.of(FILESYSTEM_READ), categories(metadata));
        assertTrue(metadata.stream().anyMatch(f -> f.reason().contains("metadata")));
        var memory = categories(analyse("memory.py", "import io\nstream = io.BytesIO()\nstream.write(b'value')\n"));
        assertEquals(Set.of(BINARY_ARCHIVES), memory);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "import json as j\ndef parse(j):\n    return j.loads('x')\n",
            "import json as j\nj = object()\nj.loads('x')\n",
            "def open(*args):\n    return None\nopen('x', 'w')\n",
            "def work(open):\n    open('x', 'w')\n",
            "import json as j\nj.loads = lambda text: text\nj.loads('x')\n",
            "from unknown import *\nopen('x', 'w')\n",
            "import requests\nrequests.get('https://example.test')\n"
    })
    void pythonSuppressesShadowedReboundAndThirdPartyTargets(String code) throws Exception {
        assertTrue(analyse("shadow.py", code).isEmpty());
    }

    @Test void pythonLocalModuleShadowsStandardLibrary() throws Exception {
        Path root = directory(Map.of("json.py", "def loads(value):\n    return value\n", "consumer.py", "import json\njson.loads('value')\n"));
        assertTrue(analyser.analyse(root.toFile()).isEmpty());
    }

    @Test void pythonOtherStandardApis() throws Exception {
        var result = analyse("standard.py", """
                import hashlib as h
                import subprocess as p
                import os
                import sqlite3
                from urllib.request import urlopen as fetch
                h.sha256(b'value')
                p.run(['never-executed'])
                os.getenv('EXAMPLE')
                sqlite3.connect(':memory:')
                fetch('https://example.test')
                """);
        assertEquals(Set.of(CRYPTOGRAPHY, PROCESS_OS, CONFIGURATION_SECRETS, PERSISTENCE_CACHING, NETWORK_CLIENT), categories(result));
    }

    @Test void pythonImportsLiteralsAndDocstringsAreNotCalls() throws Exception {
        assertTrue(analyse("text.py", """
                import json
                # json.loads('x') and open('x', 'w')
                text = "open('x', 'w')"
                def example():
                    '''json.loads('x')'''
                    return text
                """).isEmpty());
    }

    @Test void pythonGlobalAndClassLexicalLookup() throws Exception {
        var result = analyse("scope.py", """
                import json
                class Parser:
                    json = object()
                    def parse(self, text):
                        return json.loads(text)
                def other():
                    global json
                    return json.loads('null')
                """);
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertEquals(2, result.size());
    }

    @Test void archiveWrapperAndSrcLayoutDoNotHideLocalPythonModules() throws Exception {
        var members = Map.of("example-1.0/pyproject.toml", "[project]\nname='example'", "example-1.0/src/json.py", "def loads(text):\n    return text\n",
                "example-1.0/src/consumer.py", "import json\njson.loads('x')\n");
        assertTrue(analyser.analyse(archive(".tar.gz", members).toFile()).isEmpty());
    }

    @Test void pythonByteStringAndEncodingLiteralAreNotMisidentified() throws Exception {
        var result = analyse("bytes.py", "note = 'coding: not-an-encoding'\nb'value'.split(b',')\n");
        assertEquals(Set.of(TEXT_PROCESSING), categories(result));
        assertTrue(result.iterator().next().reason().contains("builtins.bytes::split"));
    }

    @Test void pythonDeclaredEncodingPreservesLocations() throws Exception {
        Path py = temporary.resolve("encoded.py");
        Files.write(py, "# coding: latin-1\nimport json\ntext = 'é'; json.loads('{}')\n".getBytes(StandardCharsets.ISO_8859_1));
        var result = analyser.analyse(py.toFile());
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertTrue(result.iterator().next().reason().contains("line 3"));
    }

    @Test void pythonUnknownSpreadDoesNotAssumeReadMode() throws Exception {
        assertTrue(analyse("spread.py", "def f(path, options):\n    return open(file=path, **options)\n").isEmpty());
    }

    @Test void pythonMalformedSourceAndEncodingFailExplicitly() throws Exception {
        assertThrows(UncheckedIOException.class, () -> analyse("invalid.py", "def broken(:\n"));
        Path bytes = temporary.resolve("broken.py");
        Files.write(bytes, new byte[]{(byte)0xff});
        assertThrows(UncheckedIOException.class, () -> analyser.analyse(bytes.toFile()));
    }

}
