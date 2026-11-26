package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.ComponentDataProvider;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.jar.JarFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import static org.junit.jupiter.api.Assertions.*;

/** Verifies the deployed extension without letting test dependencies satisfy missing bundled classes. */
class PluginPackagingIT {
    @TempDir Path temporary;

    @Test void packagedExtensionLoadsThroughTheSpiAndAnalysesAllThreeLanguages() throws Exception {
        Path jar = Path.of(System.getProperty("pluginJar"));
        try (var archive = new JarFile(jar.toFile())) {
            assertNull(archive.getEntry("io/sbomble/spi/ComponentDataProvider.class"));
            assertNull(archive.getEntry("io/sbomble/spi/Analysis.class"));
            assertNotNull(archive.getEntry("META-INF/services/io.sbomble.spi.Analysis"));
            assertNull(archive.getEntry("org/slf4j/LoggerFactory.class"));
            assertNull(archive.getEntry("org/objectweb/asm/ClassReader.class"));
            assertNull(archive.getEntry("mvn/classification.csv"));
            assertNotNull(archive.getEntry("io/sbomble/plugin/classification/internal/asm/ClassReader.class"));
            assertNotNull(archive.getEntry("org/sscfort/functmapping/classifier/jvm/jdk-callsite-patterns.tsv"));
        }
        Map<String, String> inputs = Map.of(
                "pkg:maven/org.apache.commons/commons-lang3@3.18.0", TestPackages.copyArtifact(temporary, "jvm/commons-lang3-3.18.0.jar").toString(),
                "pkg:npm/fs.realpath@1.0.0", TestPackages.copyArtifact(temporary, "npm/fs.realpath-1.0.0.tgz").toString(),
                "pkg:pypi/backoff@2.2.1", TestPackages.copyArtifact(temporary, "py/backoff-2.2.1-py3-none-any.whl").toString());
        Path manifest = temporary.resolve("artifacts.json");
        new ObjectMapper().writeValue(manifest.toFile(), inputs);
        URL[] hostJars = {ComponentDataProvider.class.getProtectionDomain().getCodeSource().getLocation(),
                LoggerFactory.class.getProtectionDomain().getCodeSource().getLocation()};
        try (var host = new URLClassLoader(hostJars, ClassLoader.getPlatformClassLoader());
             var extension = new URLClassLoader(new URL[]{jar.toUri().toURL()}, host)) {
            Class<?> spi = host.loadClass("io.sbomble.spi.ComponentDataProvider");
            Object provider = ServiceLoader.load(spi, extension).iterator().next();
            assertEquals(ComponentClassificationProvider.class.getName(), provider.getClass().getName());
            Class<?> contextType = host.loadClass("io.sbomble.spi.Context");
            Object context = Proxy.newProxyInstance(host, new Class<?>[]{contextType}, (proxy, method, args) -> switch (method.getName()) {
                case "setting" -> Optional.ofNullable(Map.of("artifacts", manifest.toString(), "offline", "true").get(args[0]));
                case "document" -> Optional.empty();
                case "workingDirectory" -> temporary.resolve("work");
                default -> throw new UnsupportedOperationException(method.getName());
            });
            provider.getClass().getMethod("init", contextType).invoke(provider, context);
            for (var entry : Map.of("pkg:maven/org.apache.commons/commons-lang3@3.18.0", "serialization",
                    "pkg:npm/fs.realpath@1.0.0", "filesystem-read", "pkg:pypi/backoff@2.2.1", "concurrency-scheduling").entrySet()) {
                var data = (Map<?, ?>) provider.getClass().getMethod("data", String.class).invoke(provider, entry.getKey());
                assertTrue(((Set<?>) data.get("categories")).contains(entry.getValue()), entry.getKey());
            }
            Class<?> analysisSpi = host.loadClass("io.sbomble.spi.Analysis");
            Object analysis = ServiceLoader.load(analysisSpi, extension).iterator().next();
            assertEquals(UnexpectedFunctionalityAnalysis.class.getName(), analysis.getClass().getName());
            analysis.getClass().getMethod("init", contextType).invoke(analysis, context);
            Class<?> registryType = host.loadClass("io.sbomble.spi.Registry");
            Object registry = Proxy.newProxyInstance(host, new Class<?>[]{registryType}, (proxy, method, args) -> Optional.of(provider));
            analysis.getClass().getMethod("resolved", registryType).invoke(analysis, registry);
            Class<?> componentType = host.loadClass("io.sbomble.model.Component");
            Class<?> sbomType = host.loadClass("io.sbomble.model.Sbom");
            Object root = componentType.getConstructor(String.class).newInstance("root");
            for (String purl : inputs.keySet()) {
                Object dependency = componentType.getConstructor(String.class).newInstance(purl);
                componentType.getMethod("addDependency", componentType).invoke(root, dependency);
            }
            Object sbom = sbomType.getConstructor(String.class, String.class, String.class, String.class)
                    .newInstance("test", "CycloneDX", "1.6", "test.json");
            sbomType.getMethod("setRoot", componentType).invoke(sbom, root);
            Object result = analysis.getClass().getMethod("analyse", sbomType, Map.class)
                    .invoke(analysis, sbom, Map.of("categories", java.util.List.of("filesystem-read", "serialization")));
            var findings = (java.util.List<?>) result.getClass().getMethod("findings").invoke(result);
            assertFalse(findings.isEmpty());
            for (Object finding : findings) assertEquals(UnexpectedFunctionalityAnalysis.UNEXPECTED,
                    finding.getClass().getMethod("kind").invoke(finding));
            String report = (String) analysis.getClass().getMethod("getAnalysisReport", sbomType, Map.class)
                    .invoke(analysis, sbom, Map.of("categories", java.util.List.of("filesystem-read", "serialization")));
            assertTrue(report.contains("| API | Caller | Package entry | Location |"));
            assertTrue(report.contains("`fs::lstatSync`"));
            assertTrue(report.contains("java.io.ObjectInputStream::readObject"));
        }
    }
}
