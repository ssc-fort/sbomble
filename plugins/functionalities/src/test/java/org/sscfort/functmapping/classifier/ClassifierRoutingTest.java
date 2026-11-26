package org.sscfort.functmapping.classifier;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;

import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.sscfort.functmapping.classifier.jvm.JvmClassifier;
import org.sscfort.functmapping.classifier.npm.NpmClassifier;
import org.sscfort.functmapping.classifier.py.PyClassifier;

class ClassifierRoutingTest {
    @TempDir Path temporary;

    @ParameterizedTest
    @ValueSource(strings = {"directory", ".zip", ".jar", ".war"})
    void mergesAllThreeBackendsForMixedInputs(String format) throws Exception {
        // A directory suffix must not make the router mistake it for a single source file.
        Path root = Files.createDirectory(temporary.resolve("mixed.py"));
        Files.writeString(root.resolve("example.py"), "import pickle\npickle.dumps(None)\n");
        Files.writeString(root.resolve("example.js"), "const fs = require('node:fs'); fs.readFileSync('unused');");
        Path classfile = root.resolve("fixture/Configuration.class");
        Files.createDirectories(classfile.getParent());
        Files.write(classfile, configurationClass());
        Path input = root;
        if (!format.equals("directory")) {
            input = temporary.resolve("mixed" + format);
            try (var zip = new ZipOutputStream(Files.newOutputStream(input)); var paths = Files.walk(root)) {
                for (Path file : paths.filter(Files::isRegularFile).sorted().toList()) {
                    zip.putNextEntry(new ZipEntry(root.relativize(file).toString().replace('\\', '/')));
                    zip.write(Files.readAllBytes(file));
                    zip.closeEntry();
                }
            }
        }
        var jvm = new JvmClassifier().analyse(input.toFile());
        var npm = new NpmClassifier().analyse(input.toFile());
        var py = new PyClassifier().analyse(input.toFile());
        assertEquals(Set.of(CONFIGURATION_SECRETS), categories(jvm));
        assertEquals(Set.of(FILESYSTEM_READ), categories(npm));
        assertEquals(Set.of(SERIALIZATION), categories(py));
        var expected = new LinkedHashSet<FunctionalityMapping>();
        expected.addAll(jvm);
        expected.addAll(npm);
        expected.addAll(py);
        var facade = new FunctionalityAnalyser(17);
        var actual = facade.analyse(input.toFile());
        assertEquals(expected, actual);
        assertEquals(3, actual.size());
        assertEquals(List.copyOf(actual), List.copyOf(facade.analyse(input.toFile())));
        assertThrows(UnsupportedOperationException.class, actual::clear);
    }

    @ParameterizedTest
    @CsvSource({"jvm, commons-lang3-3.18.0.jar", "py, backoff-2.2.1-py3-none-any.whl",
            "py, backoff-2.2.1.tar.gz", "npm, fs.realpath-1.0.0.tgz"})
    void routesPublishedPackagesToTheirBackend(String ecosystem, String name) throws Exception {
        var artifact = TestPackages.copyArtifact(temporary, ecosystem + "/" + name);
        var expected = switch (ecosystem) {
            case "jvm" -> new JvmClassifier(17).analyse(artifact);
            case "py" -> new PyClassifier().analyse(artifact);
            case "npm" -> new NpmClassifier().analyse(artifact);
            default -> throw new AssertionError(ecosystem);
        };
        assertFalse(expected.isEmpty());
        assertEquals(expected, new FunctionalityAnalyser(17).analyse(artifact));
    }

    @Test void pythonBackendDoesNotParseJavascript() throws Exception {
        Files.writeString(temporary.resolve("example.py"), "import json\njson.loads('null')\n");
        Files.writeString(temporary.resolve("invalid.js"), "function broken( {");
        var result = new PyClassifier().analyse(temporary.toFile());
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertThrows(UnsupportedOperationException.class, result::clear);
        assertThrows(UncheckedIOException.class, () -> new FunctionalityAnalyser().analyse(temporary.toFile()));
    }

    @Test void npmBackendDoesNotParsePython() throws Exception {
        Files.writeString(temporary.resolve("example.js"), "JSON.parse('null');");
        Files.writeString(temporary.resolve("invalid.py"), "def broken(:\n");
        var result = new NpmClassifier().analyse(temporary.toFile());
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertThrows(UnsupportedOperationException.class, result::clear);
        assertThrows(UncheckedIOException.class, () -> new FunctionalityAnalyser().analyse(temporary.toFile()));
    }

    @Test void jvmBackendDoesNotParseSourceFiles() throws Exception {
        Files.write(temporary.resolve("Configuration.class"), configurationClass());
        Files.writeString(temporary.resolve("invalid.py"), "def broken(:\n");
        Files.writeString(temporary.resolve("invalid.js"), "function broken( {");
        assertEquals(Set.of(CONFIGURATION_SECRETS), categories(new JvmClassifier().analyse(temporary.toFile())));
    }

    @Test void independentSourceBackendsRejectInvalidInputs() throws Exception {
        var py = new PyClassifier();
        var npm = new NpmClassifier();
        assertThrows(NullPointerException.class, () -> py.analyse(null));
        assertThrows(NullPointerException.class, () -> npm.analyse(null));
        var missing = temporary.resolve("missing.whl").toFile();
        assertThrows(UncheckedIOException.class, () -> py.analyse(missing));
        assertThrows(UncheckedIOException.class, () -> npm.analyse(missing));
        Path unsupported = temporary.resolve("unsupported.rpm");
        Files.writeString(unsupported, "unsupported");
        assertThrows(IllegalArgumentException.class, () -> py.analyse(unsupported.toFile()));
        assertThrows(IllegalArgumentException.class, () -> npm.analyse(unsupported.toFile()));
    }

    private static Set<FunctionalityCategory> categories(Set<FunctionalityMapping> findings) {
        return findings.stream().map(FunctionalityMapping::category).collect(java.util.stream.Collectors.toSet());
    }

    private static byte[] configurationClass() {
        var writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "fixture/Configuration", null, "java/lang/Object", null);
        var method = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "environment", "()Ljava/lang/String;", null, null);
        method.visitCode();
        method.visitLdcInsn("EXAMPLE");
        method.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "getenv", "(Ljava/lang/String;)Ljava/lang/String;", false);
        method.visitInsn(Opcodes.ARETURN);
        method.visitMaxs(1, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }
}
