package org.sscfort.functmapping.classifier.jvm;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;

import org.sscfort.functmapping.classifier.FunctionalityCategory;
import org.sscfort.functmapping.classifier.FunctionalityMapping;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Collectors;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JvmClassifierTest {
    @TempDir Path temporary;
    private final JvmClassifier analyser = new JvmClassifier();

    @Test void explainsReflectionCallsitesAndTheirEnclosingMethods() throws Exception {
        Path classes = compile("fixture.Example", """
                package fixture;
                public class Example {
                    public void inspect(java.lang.reflect.Method method) throws Exception {
                        method.invoke(null);
                        Class.forName("not.installed.Target");
                    }
                }
                """);
        var findings = analyser.analyse(classes.toFile());
        assertEquals(Set.of(REFLECTION_DYNAMIC_LOADING), categories(findings));
        assertEquals(2, findings.size());
        assertTrue(findings.stream().anyMatch(f -> f.reason().contains("`java.lang.reflect.Method::invoke`")));
        assertTrue(findings.stream().anyMatch(f -> f.reason().contains("java.lang.Class::forName")));
        assertTrue(findings.stream().allMatch(f -> f.reason().contains("fixture.Example::inspect")
                && f.reason().contains("descriptor") && f.reason().contains("line ")));
        assertThrows(UnsupportedOperationException.class, findings::clear);
    }

    @ParameterizedTest
    @CsvSource({"read, filesystem-read", "write, filesystem-write", "move, filesystem-write",
            "metadata, filesystem-read", "listing, filesystem-read"})
    void distinguishesFilesystemOperations(String operation, String expected) throws Exception {
        String body = switch (operation) {
            case "read" -> "java.nio.file.Files.readString(path);";
            case "write" -> "java.nio.file.Files.writeString(path, \"value\");";
            case "move" -> "java.nio.file.Files.move(path, path);";
            case "metadata" -> "java.nio.file.Files.exists(path);";
            case "listing" -> "java.nio.file.Files.list(path);";
            default -> throw new AssertionError(operation);
        };
        Path classes = compile("fixture.Fs", "package fixture; public class Fs { void work(java.nio.file.Path path) throws Exception { " + body + " } }");
        var findings = analyser.analyse(classes.toFile());
        assertEquals(Set.of(FunctionalityCategory.fromLabel(expected)), categories(findings));
        if (operation.equals("metadata")) assertTrue(findings.iterator().next().reason().contains("metadata"));
        if (operation.equals("listing")) assertTrue(findings.iterator().next().reason().contains("listing"));
    }

    @ParameterizedTest
    @CsvSource({"pathPath, true, true", "streamPath, false, true", "pathStream, true, false"})
    void usesCopyOverloadDescriptorsForDirections(String variant, boolean reads, boolean writes) throws Exception {
        String body = switch (variant) {
            case "pathPath" -> "java.nio.file.Files.copy(a, b);";
            case "streamPath" -> "java.nio.file.Files.copy(in, b);";
            case "pathStream" -> "java.nio.file.Files.copy(a, out);";
            default -> throw new AssertionError(variant);
        };
        Path classes = compile("fixture.Copy", "package fixture; public class Copy { void work(java.nio.file.Path a, java.nio.file.Path b, java.io.InputStream in, java.io.OutputStream out) throws Exception { " + body + " } }");
        var found = categories(analyser.analyse(classes.toFile()));
        assertEquals(reads, found.contains(FILESYSTEM_READ));
        assertEquals(writes, found.contains(FILESYSTEM_WRITE));
    }

    @Test void doesNotInferFilesFromMemoryStreamsStandardStreamsOrLexicalPaths() throws Exception {
        Path classes = compile("fixture.Memory", """
                package fixture;
                public class Memory {
                    void work(java.io.InputStream in, java.io.OutputStream out) throws Exception {
                        new java.io.File("example").toPath().resolve("child").normalize();
                        new java.io.ByteArrayInputStream(new byte[0]).read();
                        new java.io.ByteArrayOutputStream().write(1);
                        new java.io.PrintWriter(out).println("example");
                        new java.io.PrintStream(out).println("example");
                        new java.util.Scanner("example").hasNext();
                        System.out.println("example");
                        System.in.read();
                        in.transferTo(out);
                    }
                }
                """);
        var found = categories(analyser.analyse(classes.toFile()));
        assertFalse(found.contains(FILESYSTEM_READ));
        assertFalse(found.contains(FILESYSTEM_WRITE));
    }

    @ParameterizedTest
    @CsvSource({"r, false", "rw, true", "rwd, true", "rws, true"})
    void resolvesConstantRandomAccessModesThroughLocals(String mode, boolean writes) throws Exception {
        Path classes = compile("fixture.RandomFile", "package fixture; public class RandomFile { void open() throws Exception { String mode = \"" + mode + "\"; new java.io.RandomAccessFile(\"unused\", mode); } }");
        var found = categories(analyser.analyse(classes.toFile()));
        assertTrue(found.contains(FILESYSTEM_READ));
        assertEquals(writes, found.contains(FILESYSTEM_WRITE));
    }

    @ParameterizedTest
    @ValueSource(strings = {"mode", "choose ? \"rw\" : mode", "choose ? \"r\" : \"rw\""})
    void doesNotAssumeDirectionsForUnknownOrMergedModes(String expression) throws Exception {
        Path classes = compile("fixture.DynamicFile", "package fixture; public class DynamicFile { void open(String mode, boolean choose) throws Exception { String selected = " + expression + "; new java.io.RandomAccessFile(\"unused\", selected); } }");
        assertTrue(analyser.analyse(classes.toFile()).isEmpty());
    }

    @Test void distinguishesObjectSerializationFromGenericXmlAndCompression() throws Exception {
        Path serial = compile("fixture.Serial", """
                package fixture;
                public class Serial {
                    void write(java.io.OutputStream out) throws Exception {
                        new java.io.ObjectOutputStream(out).writeObject("value");
                    }
                    Object read(java.io.InputStream in) throws Exception {
                        return new java.io.ObjectInputStream(in).readObject();
                    }
                }
                """);
        assertEquals(Set.of(SERIALIZATION), categories(analyser.analyse(serial.toFile())));
        Path xml = compile("fixture.Xml", """
                package fixture;
                public class Xml {
                    void read(javax.xml.parsers.DocumentBuilder parser, org.xml.sax.InputSource source) throws Exception {
                        parser.parse(source);
                    }
                }
                """);
        assertEquals(Set.of(STRUCTURED_DATA), categories(analyser.analyse(xml.toFile())));
        Path zip = compile("fixture.Compression", """
                package fixture;
                public class Compression {
                    void compress(java.io.OutputStream out) throws Exception {
                        new java.util.zip.GZIPOutputStream(out).write(new byte[0]);
                    }
                }
                """);
        assertEquals(Set.of(BINARY_ARCHIVES), categories(analyser.analyse(zip.toFile())));
    }

    @Test void ignoresImportsLiteralsAndIncidentalBuildMetadata() throws Exception {
        Path classes = compile("fixture.Literals", """
                package fixture;
                import java.lang.reflect.Method;
                @Deprecated public class Literals {
                    Class<?> type = Method.class;
                    String text = "Class.forName and Method::invoke";
                }
                """);
        assertTrue(analyser.analyse(classes.toFile()).isEmpty());
        Path pom = temporary.resolve("artifact.pom");
        Files.writeString(pom, "<project><build><plugins><plugin>maven-compiler-plugin</plugin></plugins></build></project>");
        assertTrue(analyser.analyse(pom.toFile()).isEmpty());
        Path jar = jar("metadata.jar", Map.of("META-INF/maven/example/pom.xml", Files.readAllBytes(pom),
                "Example.java", "Class.forName(\"unused\")".getBytes()), false);
        assertTrue(analyser.analyse(jar.toFile()).isEmpty());
    }

    @Test void doesNotFollowThirdPartyCallsOrNestedDependencyJars() throws Exception {
        Path classes = compile(Map.of("fixture.Caller", """
                package fixture;
                public class Caller {
                    void work(upstream.Method method) { method.invoke(); }
                }
                """, "upstream.Method", "package upstream; public class Method { public void invoke() {} }"), true, 17);
        assertTrue(analyser.analyse(classes.toFile()).isEmpty());
        Path dependency = compile("dependency.Calls", "package dependency; public class Calls { void invoke() throws Exception { Class.forName(\"unused\"); } }");
        Path nested = jar("dependency.jar", classBytes(dependency), false);
        Map<String, byte[]> outer = new LinkedHashMap<>(classBytes(classes));
        outer.put("BOOT-INF/lib/dependency.jar", Files.readAllBytes(nested));
        assertTrue(analyser.analyse(jar("outer.jar", outer, false).toFile()).isEmpty());
    }

    @Test void recognisesInheritedJdkCallsButNotLocalOverrides() throws Exception {
        Path inherited = compile("fixture.Inherited", """
                package fixture;
                public class Inherited extends ClassLoader {
                    void work() throws Exception { loadClass("unused"); }
                }
                """);
        var found = analyser.analyse(inherited.toFile());
        assertEquals(Set.of(REFLECTION_DYNAMIC_LOADING), categories(found));
        assertTrue(found.iterator().next().reason().contains("java.lang.ClassLoader::loadClass"));
        Path overridden = compile("fixture.Overridden", """
                package fixture;
                public class Overridden extends ClassLoader {
                    @Override public Class<?> loadClass(String name) { return null; }
                    void work() { loadClass("unused"); }
                }
                """);
        assertTrue(analyser.analyse(overridden.toFile()).isEmpty());
        Path iface = compile("fixture.InheritedInterface", """
                package fixture;
                public class InheritedInterface {
                    interface Database extends java.sql.Connection {}
                    void work(Database database) throws Exception { database.commit(); }
                }
                """);
        assertEquals(Set.of(PERSISTENCE_CACHING), categories(analyser.analyse(iface.toFile())));
    }

    @Test void catchesMethodReferencesWithoutLabellingAllLambdasOrConcatenationAsReflection() throws Exception {
        Path references = compile("fixture.Reference", """
                package fixture;
                public class Reference {
                    interface Loader { Class<?> load(String name) throws Exception; }
                    Loader factory() { return Class::forName; }
                }
                """);
        var found = analyser.analyse(references.toFile());
        assertEquals(Set.of(REFLECTION_DYNAMIC_LOADING), categories(found));
        assertTrue(found.iterator().next().reason().contains("method-reference target"));
        Path ordinary = compile("fixture.Lambda", """
                package fixture;
                public class Lambda {
                    Runnable task() { return () -> {}; }
                    String text(int i) { return "value=" + i; }
                }
                """);
        assertTrue(analyser.analyse(ordinary.toFile()).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void analysesCapturedAndNestedLambdaBodiesWithOrWithoutDebugInformation(boolean debug) throws Exception {
        Path classes = compile(Map.of("fixture.LambdaBodies", """
                package fixture;
                public class LambdaBodies {
                    interface Operation { void run() throws Exception; }
                    Operation work(java.nio.file.Path path, java.lang.reflect.Method method) {
                        return () -> {
                            java.nio.file.Files.readAllBytes(path);
                            method.invoke(null);
                        };
                    }
                    java.util.function.Supplier<Operation> nested(java.nio.file.Path path) {
                        return () -> () -> java.nio.file.Files.delete(path);
                    }
                }
                """), debug, 17);
        var type = new org.objectweb.asm.tree.ClassNode();
        new org.objectweb.asm.ClassReader(Files.readAllBytes(classes.resolve("fixture/LambdaBodies.class")))
                .accept(type, 0);
        long lambdaFactories = type.methods.stream().flatMap(m -> Arrays.stream(m.instructions.toArray()))
                .filter(i -> i instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode dynamic
                        && dynamic.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")).count();
        assertEquals(3, lambdaFactories, "Fixture must exercise invokedynamic, including a nested lambda");
        assertTrue(type.methods.stream().anyMatch(m -> m.name.startsWith("lambda$work$")
                && (m.access & org.objectweb.asm.Opcodes.ACC_SYNTHETIC) != 0));

        // Analyse a JAR without executing the factories or invoking the lambdas.
        var found = analyser.analyse(jar("lambda-bodies.jar", classBytes(classes), false).toFile());
        assertEquals(Set.of(FILESYSTEM_READ, FILESYSTEM_WRITE, REFLECTION_DYNAMIC_LOADING), categories(found));
        assertEquals(3, found.size());
        assertTrue(found.stream().anyMatch(f -> f.reason().contains("java.nio.file.Files::readAllBytes")
                && f.reason().contains("fixture.LambdaBodies::lambda$work$")));
        assertTrue(found.stream().anyMatch(f -> f.reason().contains("java.lang.reflect.Method::invoke")
                && f.reason().contains("fixture.LambdaBodies::lambda$work$")));
        assertTrue(found.stream().anyMatch(f -> f.reason().contains("java.nio.file.Files::delete")
                && f.reason().contains("fixture.LambdaBodies::lambda$nested$")));
        assertTrue(found.stream().allMatch(f -> debug ? f.reason().contains(", line ")
                : f.reason().contains("source line unavailable")));
    }

    @ParameterizedTest
    @CsvSource({"false, metafactory", "true, altMetafactory"})
    void analysesJdkMethodReferencesUsingEitherLambdaBootstrap(boolean serializable, String bootstrap) throws Exception {
        String reference = serializable ? "(Loader & java.io.Serializable) Class::forName" : "Class::forName";
        Path classes = compile("fixture.LambdaReference", """
                package fixture;
                public class LambdaReference {
                    interface Loader { Class<?> load(String name) throws Exception; }
                    Loader factory() { return %s; }
                }
                """.formatted(reference));
        var type = new org.objectweb.asm.tree.ClassNode();
        new org.objectweb.asm.ClassReader(Files.readAllBytes(classes.resolve("fixture/LambdaReference.class")))
                .accept(type, 0);
        assertTrue(type.methods.stream().filter(m -> m.name.equals("factory"))
                .flatMap(m -> Arrays.stream(m.instructions.toArray()))
                .anyMatch(i -> i instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode dynamic
                        && dynamic.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")
                        && dynamic.bsm.getName().equals(bootstrap)), "Fixture must use the expected bootstrap");
        assertTrue(analyser.analyse(classes.toFile()).stream().anyMatch(f ->
                f.category() == REFLECTION_DYNAMIC_LOADING
                && f.reason().contains("method-reference target (invokedynamic)")
                && f.reason().contains("java.lang.Class::forName")
                && f.reason().contains("fixture.LambdaReference::factory")));
    }

    @Test void handlesSignaturePolymorphicMethodHandleDescriptors() throws Exception {
        Path classes = compile("fixture.Handle", """
                package fixture;
                public class Handle {
                    String call(java.lang.invoke.MethodHandle handle) throws Throwable {
                        return (String) handle.invokeExact("value");
                    }
                }
                """);
        assertEquals(Set.of(REFLECTION_DYNAMIC_LOADING), categories(analyser.analyse(classes.toFile())));
    }

    @Test void classifiesEnvironmentAndProcessCallsIndependently() throws Exception {
        Path environment = compile("fixture.Environment", "package fixture; public class Environment { String read() { return System.getenv(\"EXAMPLE\"); } }");
        assertEquals(Set.of(CONFIGURATION_SECRETS), categories(analyser.analyse(environment.toFile())));
        Path process = compile("fixture.ProcessCall", "package fixture; public class ProcessCall { void run() throws Exception { Runtime.getRuntime().exec(\"never-run\"); } }");
        assertEquals(Set.of(PROCESS_OS), categories(analyser.analyse(process.toFile())));
    }

    @Test void distinguishesNetworkRolesAndOmitsProtocolAmbiguousUrls() throws Exception {
        Path client = compile("fixture.Client", """
                package fixture;
                public class Client {
                    void request(java.net.http.HttpClient client, java.net.http.HttpRequest request) throws Exception {
                        client.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());
                    }
                }
                """);
        assertEquals(Set.of(NETWORK_CLIENT), categories(analyser.analyse(client.toFile())));
        Path server = compile("fixture.Server", "package fixture; public class Server { void listen() throws Exception { new java.net.ServerSocket(0).accept(); } }");
        assertEquals(Set.of(NETWORK_SERVER), categories(analyser.analyse(server.toFile())));
        Path url = compile("fixture.Url", "package fixture; public class Url { void read() throws Exception { new java.net.URL(\"file:///unused\").openStream(); new java.net.Socket(); } }");
        assertTrue(analyser.analyse(url.toFile()).isEmpty());
    }

    @Test void catchesCompilerAndCryptoApiCalls() throws Exception {
        Path classes = compile("fixture.Tools", """
                package fixture;
                public class Tools {
                    void compile(javax.tools.JavaCompiler.CompilationTask task) { task.call(); }
                    byte[] digest() throws Exception { return java.security.MessageDigest.getInstance("SHA-256").digest(new byte[0]); }
                }
                """);
        assertEquals(Set.of(BUILD_DEVELOPMENT, CODE_GENERATION_EXECUTION, CRYPTOGRAPHY), categories(analyser.analyse(classes.toFile())));
    }

    @Test void neverInitialisesAnalysedClasses() throws Exception {
        Path marker = temporary.resolve("must-not-exist");
        Path classes = compile("fixture.Initializer", "package fixture; public class Initializer { static { try { java.nio.file.Files.writeString(java.nio.file.Path.of(\"" + marker + "\"), \"executed\"); } catch (Exception e) { throw new RuntimeException(e); } } }");
        assertTrue(categories(analyser.analyse(classes.toFile())).contains(FILESYSTEM_WRITE));
        assertFalse(Files.exists(marker));
    }

    @Test void supportsSingleClassesJarsAndNoDebugInformationDeterministically() throws Exception {
        Path classes = compile(Map.of("fixture.NoDebug", "package fixture; public class NoDebug { void call() throws Exception { Class.forName(\"unused\"); } }"), false, 17);
        Path single = classes.resolve("fixture/NoDebug.class");
        var fromClass = analyser.analyse(single.toFile());
        assertTrue(fromClass.iterator().next().reason().contains("source line unavailable"));
        assertNull(fromClass.iterator().next().callsite().line());
        assertNotNull(fromClass.iterator().next().callsite().instruction());
        Path archive = jar("classes.jar", classBytes(classes), false);
        var first = analyser.analyse(archive.toFile());
        assertEquals(List.copyOf(first), List.copyOf(analyser.analyse(archive.toFile())));
        assertEquals(categories(fromClass), categories(first));
    }

    @Test void selectsMultiReleaseVariantsInsteadOfUnioningTheirCapabilities() throws Exception {
        Path base = compile(Map.of("fixture.Versioned", "package fixture; public class Versioned {}"), true, 8);
        Path nine = compile(Map.of("fixture.Versioned", "package fixture; public class Versioned { boolean read(java.io.File file) { return file.exists(); } }"), true, 8);
        Path seventeen = compile(Map.of("fixture.Versioned", "package fixture; public class Versioned { void run() throws Exception { Runtime.getRuntime().exec(\"never-run\"); } }"), true, 8);
        Path future = compile(Map.of("fixture.Versioned", "package fixture; public class Versioned { void load() throws Exception { Class.forName(\"unused\"); } }"), true, 8);
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("fixture/Versioned.class", Files.readAllBytes(base.resolve("fixture/Versioned.class")));
        entries.put("META-INF/versions/9/fixture/Versioned.class", Files.readAllBytes(nine.resolve("fixture/Versioned.class")));
        entries.put("META-INF/versions/17/fixture/Versioned.class", Files.readAllBytes(seventeen.resolve("fixture/Versioned.class")));
        entries.put("META-INF/versions/99/fixture/Versioned.class", Files.readAllBytes(future.resolve("fixture/Versioned.class")));
        Path archive = jar("multi.jar", entries, true);
        assertTrue(new JvmClassifier(8).analyse(archive.toFile()).isEmpty());
        assertEquals(Set.of(FILESYSTEM_READ), categories(new JvmClassifier(11).analyse(archive.toFile())));
        assertEquals(Set.of(PROCESS_OS), categories(new JvmClassifier(17).analyse(archive.toFile())));
        assertTrue(analyser.analyse(jar("not-multi.jar", entries, false).toFile()).isEmpty());
    }

    @Test void rejectsUnreadableInvalidAndUnsupportedInputs() throws Exception {
        assertThrows(NullPointerException.class, () -> analyser.analyse(null));
        assertThrows(UncheckedIOException.class, () -> analyser.analyse(temporary.resolve("missing.jar").toFile()));
        Path invalidClass = temporary.resolve("broken.class");
        Files.write(invalidClass, new byte[]{0, 1, 2});
        assertThrows(UncheckedIOException.class, () -> analyser.analyse(invalidClass.toFile()));
        Path invalidJar = temporary.resolve("broken.jar");
        Files.writeString(invalidJar, "not a zip");
        assertThrows(UncheckedIOException.class, () -> analyser.analyse(invalidJar.toFile()));
        Path unsupported = temporary.resolve("package.rpm");
        Files.writeString(unsupported, "unsupported ecosystem");
        assertThrows(IllegalArgumentException.class, () -> analyser.analyse(unsupported.toFile()));
        assertThrows(IllegalArgumentException.class, () -> new JvmClassifier(7));
    }

    private static Set<FunctionalityCategory> categories(Set<FunctionalityMapping> mappings) {
        return mappings.stream().map(FunctionalityMapping::category).collect(Collectors.toSet());
    }

    private Path compile(String className, String source) throws IOException {
        return compile(Map.of(className, source), true, 17);
    }

    private Path compile(Map<String, String> sources, boolean debug, int release) throws IOException {
        Path root = Files.createTempDirectory(temporary, "compile-");
        Path output = Files.createDirectory(root.resolve("classes"));
        var files = new ArrayList<Path>();
        for (var entry : sources.entrySet()) {
            Path source = root.resolve("src/" + entry.getKey().replace('.', '/') + ".java");
            Files.createDirectories(source.getParent());
            Files.writeString(source, entry.getValue());
            files.add(source);
        }
        var compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "Tests require a JDK, not a JRE");
        try (var manager = compiler.getStandardFileManager(null, null, null)) {
            var units = manager.getJavaFileObjectsFromPaths(files);
            var options = List.of("--release", Integer.toString(release), debug ? "-g" : "-g:none", "-proc:none", "-Xlint:-options",
                    "-classpath", output.toString(), "-d", output.toString());
            assertTrue(compiler.getTask(null, manager, null, options, null, units).call(), "Fixture compilation failed");
        }
        return output;
    }

    private Map<String, byte[]> classBytes(Path directory) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try (var paths = Files.walk(directory)) {
            for (var path : paths.filter(Files::isRegularFile).sorted().toList()) {
                entries.put(directory.relativize(path).toString().replace('\\', '/'), Files.readAllBytes(path));
            }
        }
        return entries;
    }

    private Path jar(String name, Map<String, byte[]> entries, boolean multiRelease) throws IOException {
        Path jar = temporary.resolve(name);
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        if (multiRelease) manifest.getMainAttributes().putValue("Multi-Release", "true");
        try (var out = new JarOutputStream(Files.newOutputStream(jar), manifest)) {
            for (var entry : entries.entrySet()) {
                out.putNextEntry(new JarEntry(entry.getKey()));
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
        return jar;
    }
}
