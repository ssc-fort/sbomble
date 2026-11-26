/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Context;
import io.sbomble.spi.Document;
import io.sbomble.spi.ServiceUnavailableException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import static org.junit.jupiter.api.Assertions.*;

class ComponentClassificationProviderTest {
    @TempDir Path temporary;

    static Context context(Path work, Map<String, String> settings) {
        return new Context() {
            @Override public Optional<String> setting(String key) { return Optional.ofNullable(settings.get(key)); }
            @Override public Optional<Document> document() { return Optional.empty(); }
            @Override public Path workingDirectory() { return work; }
        };
    }

    private ComponentClassificationProvider provider(Map<String, String> artifacts) throws Exception {
        Path manifest = temporary.resolve("artifacts.json");
        new ObjectMapper().writeValue(manifest.toFile(), artifacts);
        var provider = new ComponentClassificationProvider();
        provider.init(context(temporary.resolve("work"), Map.of("artifacts", manifest.toString(), "offline", "true")));
        return provider;
    }

    @Test void classifiesPublishedPackagesAcrossAllThreeEcosystemsWithEvidence() throws Exception {
        var jar = TestPackages.copyArtifact(temporary, "jvm/commons-lang3-3.18.0.jar");
        var tgz = TestPackages.copyArtifact(temporary, "npm/fs.realpath-1.0.0.tgz");
        var wheel = TestPackages.copyArtifact(temporary, "py/backoff-2.2.1-py3-none-any.whl");
        Map<String, String> artifacts = Map.of(
                "pkg:maven/org.apache.commons/commons-lang3@3.18.0", jar.getAbsolutePath(),
                "pkg:npm/fs.realpath@1.0.0", tgz.getAbsolutePath(),
                "pkg:pypi/backoff@2.2.1", wheel.getAbsolutePath());
        var provider = provider(artifacts);
        assertTrue(provider.classify("pkg:maven/org.apache.commons/commons-lang3@3.18.0").contains("serialization"));
        assertTrue(provider.classify("pkg:npm/fs.realpath@1.0.0").contains("filesystem-read"));
        assertFalse(provider.classify("pkg:npm/fs.realpath@1.0.0").contains("filesystem-write"));
        assertTrue(provider.classify("pkg:pypi/backoff@2.2.1").containsAll(Set.of("concurrency-scheduling", "logging-observability")));
        var data = provider.data("pkg:npm/fs.realpath@1.0.0");
        assertEquals("pkg:npm/fs.realpath@1.0.0", data.get(ComponentClassificationProvider.MATCHED));
        var evidence = (List<?>) data.get(ComponentClassificationProvider.EVIDENCE);
        assertFalse(evidence.isEmpty());
        var first = (Map<?, ?>) evidence.get(0);
        assertEquals("filesystem-read", first.get("category"));
        assertTrue(first.get("reason").toString().contains("fs"));
        assertFalse(data.containsKey(ComponentClassificationProvider.NOTE));
        var provenance = (Map<?, ?>) data.get(ComponentClassificationProvider.PROVENANCE);
        assertEquals("functionality-mapping-classifier", provenance.get("classifier"));
        assertTrue(provenance.get("artifact").toString().startsWith("file:"));
        assertThrows(UnsupportedOperationException.class, () -> data.put("bad", "value"));
    }

    @Test void versionsSelectDifferentContentsAndNeverFallBackToTheOldDatabase() throws Exception {
        Path read = Files.writeString(temporary.resolve("read.py"), "open('file', 'r')\n");
        Path write = Files.writeString(temporary.resolve("write.py"), "open('file', 'w')\n");
        var provider = provider(Map.of("pkg:pypi/example@1.0", read.toString(), "pkg:pypi/example@2.0", write.toString()));
        assertEquals(Set.of("filesystem-read"), provider.classify("pkg:pypi/example@1.0"));
        assertEquals(Set.of("filesystem-write"), provider.classify("pkg:pypi/example@2.0"));
        assertThrows(ServiceUnavailableException.class, () -> provider.classify("pkg:pypi/example@3.0"));
    }

    @Test void emptyAnalysisIsUnknownWithAnExplanationAndNoInventedEvidence() throws Exception {
        Path pom = Files.writeString(temporary.resolve("library.pom"), "<project/>\n");
        String purl = "pkg:maven/org.slf4j/slf4j-api@2.0.19?type=pom";
        var provider = provider(Map.of(purl, pom.toString()));
        var data = provider.data(purl);
        assertEquals(Set.of("unknown"), data.get(ComponentClassificationProvider.CATEGORIES));
        assertEquals(List.of(), data.get(ComponentClassificationProvider.EVIDENCE));
        assertTrue(data.get(ComponentClassificationProvider.NOTE).toString().contains("unassessed"));
        assertTrue(data.containsKey(ComponentClassificationProvider.PROVENANCE));
    }

    @Test void unsupportedOrUnversionedIdentifiersAreExplainedWithoutResolution() throws Exception {
        var provider = provider(Map.of());
        for (String id : List.of("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", "not-a-purl", "pkg:maven",
                "pkg:golang/github.com/gorilla/mux@1.8.0", "pkg:maven/org.slf4j/slf4j-api", "pkg:npm/lodash@latest")) {
            var data = provider.data(id);
            assertEquals(Set.of("unknown"), data.get(ComponentClassificationProvider.CATEGORIES), id);
            assertNotNull(data.get(ComponentClassificationProvider.NOTE), id);
            assertFalse(data.containsKey(ComponentClassificationProvider.PROVENANCE), id);
        }
        for (String id : new String[]{null, "", " "}) assertThrows(IllegalArgumentException.class, () -> provider.data(id));
    }

    @Test void corruptAndMissingInputsFailExplicitly() throws Exception {
        Path corrupt = Files.writeString(temporary.resolve("corrupt.jar"), "not a zip");
        var provider = provider(Map.of("pkg:maven/example/corrupt@1.0", corrupt.toString(),
                "pkg:maven/example/missing@1.0", temporary.resolve("absent.jar").toString()));
        assertThrows(ServiceUnavailableException.class, () -> provider.data("pkg:maven/example/corrupt@1.0"));
        assertThrows(ServiceUnavailableException.class, () -> provider.data("pkg:maven/example/missing@1.0"));
    }

    @Test void lifecycleAndSettingsAreValidated() {
        var provider = new ComponentClassificationProvider();
        assertThrows(ServiceUnavailableException.class, provider::available);
        assertThrows(ServiceUnavailableException.class, () -> provider.classify("pkg:pypi/example@1.0"));
        assertThrows(ServiceUnavailableException.class, () -> provider.init(context(temporary, Map.of("targetJavaVersion", "bad"))));
        assertThrows(ServiceUnavailableException.class, () -> provider.init(context(temporary, Map.of("offline", "bad"))));
        assertTrue(ServiceLoader.load(ComponentDataProvider.class).stream()
                .anyMatch(service -> service.type().equals(ComponentClassificationProvider.class)));
    }
}
