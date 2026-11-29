package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.model.Component;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Sbom;
import io.sbomble.model.SbomCopy;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Finding;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Services;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sscfort.functmapping.classifier.FunctionalityCategory;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.*;

class UnexpectedFunctionalityAnalysisTest {
    @TempDir Path temporary;

    private static class Classifier implements ComponentDataProvider {
        final Map<String, Map<String, Object>> answers = new HashMap<>();
        final List<String> calls = new ArrayList<>();
        @Override public void available() {}
        @Override public String name() { return "Test classifier"; }
        @Override public String about() { return name(); }
        @Override public Map<String, Object> data(String id) throws ServiceUnavailableException {
            calls.add(id);
            if (!answers.containsKey(id)) throw new ServiceUnavailableException("Package download failed");
            return answers.get(id);
        }
    }

    private UnexpectedFunctionalityAnalysis analysis(Classifier classifier) throws Exception {
        var analysis = new UnexpectedFunctionalityAnalysis();
        analysis.init(ComponentClassificationProviderTest.context(temporary, Map.of()));
        analysis.resolved(id -> Optional.of(classifier));
        return analysis;
    }

    private static Sbom sbom(Component root) {
        var sbom = new Sbom("test-sbom", "CycloneDX", "1.6", "test.json");
        sbom.setRoot(root);
        return sbom;
    }

    private static Map<String, Object> classified(String... labels) {
        return Map.of("categories", List.of(labels), "evidence", Arrays.stream(labels)
                .map(label -> Map.of("category", label, "reason", "Callsite evidence for " + label)).toList(),
                "provenance", Map.of("artifact", "https://example.com/package.jar"));
    }

    @Test void selectionSchemaComesFromEveryEnumCategory() throws Exception {
        var schema = new ObjectMapper().readTree(new UnexpectedFunctionalityAnalysis().getFormSchema());
        var categories = schema.path("properties").path("categories");
        assertEquals("array", categories.path("type").asText());
        assertTrue(categories.path("uniqueItems").asBoolean());
        Set<String> labels = new java.util.HashSet<>();
        categories.path("items").path("enum").forEach(value -> labels.add(value.asText()));
        assertEquals(Arrays.stream(FunctionalityCategory.values()).map(FunctionalityCategory::label).collect(Collectors.toSet()), labels);
        assertTrue(categories.path("default").isEmpty());
        assertFalse(schema.path("properties").path("includeTests").path("default").asBoolean());
    }

    @Test void selectedCategoriesFlagDirectAndTransitiveDependenciesWithEvidenceAndPaths() throws Exception {
        var root = new Component("root");
        var direct = new Component("pkg:npm/direct@1.0.0");
        var transitive = new Component("pkg:pypi/transitive@1.0");
        root.addDependency(direct);
        direct.addDependency(transitive);
        transitive.addDependency(root);
        var classifier = new Classifier();
        classifier.answers.put(direct.getId(), classified("network-client", "filesystem-read"));
        classifier.answers.put(transitive.getId(), classified("network-client", "process-os", "text-processing"));
        var analysis = analysis(classifier);
        var result = analysis.analyse(SbomCopy.of(sbom(root)), Map.of("categories", List.of("process-os", "network-client")));
        assertEquals(List.of(direct.getId(), transitive.getId()), classifier.calls);
        assertEquals(3, result.findings().size());
        Finding first = result.findings().get(0);
        assertEquals(UnexpectedFunctionalityAnalysis.UNEXPECTED, first.kind());
        assertEquals(Severity.WARN, first.severity());
        assertEquals(List.of(root.getId(), direct.getId()), first.context());
        assertEquals(List.of(direct.getId()), first.nodes());
        assertEquals("network-client", first.values().get("functionality"));
        assertEquals(1, first.values().get("evidenceCount"));
        assertEquals("Callsite evidence for network-client", first.values().get("evidence"));
        assertEquals("https://example.com/package.jar", first.values().get("artifact"));
        assertEquals(List.of(root.getId(), direct.getId(), transitive.getId()), result.findings().get(2).context());
        assertTrue(result.summary().contains("2 dependencies flagged (3 selected functionality matches)"));
        assertTrue(analysis.report(result).contains("network-client"));
        assertEquals(List.of(direct), root.getDependencies(), "the SBOM must not be changed");
    }

    @Test void duplicateOccurrencesAreClassifiedOnceButTheirAdditionalBranchesAreWalked() throws Exception {
        var root = new Component("root");
        var original = new Component("pkg:npm/original@1.0.0");
        var duplicate = new DuplicatedComponent(original);
        var child = new Component("pkg:npm/child@1.0.0");
        duplicate.addDependency(child);
        root.addDependency(original);
        root.addDependency(duplicate);
        child.addDependency(original);
        var classifier = new Classifier();
        classifier.answers.put(original.getId(), classified("network-client"));
        classifier.answers.put(child.getId(), classified("network-client"));
        var result = analysis(classifier).analyse(sbom(root), Map.of("categories", List.of("network-client")));
        assertEquals(List.of(original.getId(), child.getId()), classifier.calls);
        assertEquals(2, result.findings().size());
        assertEquals(List.of("root", original.getId(), child.getId()), result.findings().get(1).context());
    }

    @Test void testsAreExcludedUnlessRequestedAndUnselectedCategoriesDoNotFlag() throws Exception {
        var root = new Component("root");
        var runtime = new Component("pkg:npm/runtime@1.0.0");
        var test = new Component("pkg:npm/test@1.0.0");
        test.setTest(true);
        root.addDependency(runtime);
        root.addDependency(test);
        var classifier = new Classifier();
        classifier.answers.put(runtime.getId(), classified("text-processing"));
        classifier.answers.put(test.getId(), classified("network-client"));
        var analysis = analysis(classifier);
        assertTrue(analysis.analyse(sbom(root), Map.of("categories", List.of("network-client"))).findings().isEmpty());
        assertEquals(List.of(runtime.getId()), classifier.calls);
        classifier.calls.clear();
        var included = analysis.analyse(sbom(root), Map.of("categories", List.of("network-client"), "includeTests", true));
        assertEquals(List.of(runtime.getId(), test.getId()), classifier.calls);
        assertEquals(List.of(test.getId()), included.findings().get(0).nodes());
    }

    @Test void unknownAndFailedPackagesAreReportedAsUnassessedWhileOtherPackagesContinue() throws Exception {
        var root = new Component("root");
        var unknown = new Component("cpe:example");
        var failed = new Component("pkg:npm/failed@1.0.0");
        var matched = new Component("pkg:npm/matched@1.0.0");
        root.addDependency(unknown);
        root.addDependency(failed);
        root.addDependency(matched);
        var classifier = new Classifier();
        classifier.answers.put(unknown.getId(), Map.of("categories", Set.of("unknown"), "note", "Unsupported identifier"));
        classifier.answers.put(matched.getId(), classified("network-client"));
        var result = analysis(classifier).analyse(sbom(root), Map.of("categories", List.of("network-client")));
        assertEquals(3, result.findings().size());
        assertEquals(UnexpectedFunctionalityAnalysis.UNASSESSED, result.findings().get(0).kind());
        assertEquals(Severity.INFO, result.findings().get(0).severity());
        assertEquals("Unsupported identifier", result.findings().get(0).values().get("reason"));
        assertEquals("Package download failed", result.findings().get(1).values().get("reason"));
        assertEquals(UnexpectedFunctionalityAnalysis.UNEXPECTED, result.findings().get(2).kind());
        assertTrue(result.summary().contains("1 classified, 2 unassessed; 1 dependencies flagged"));
    }

    @Test void emptySelectionAndEmptyDocumentsDoNotFetchAnything() throws Exception {
        var classifier = new Classifier();
        var analysis = analysis(classifier);
        assertTrue(analysis.analyse(sbom(new Component("root")), null).summary().contains("Select one or more"));
        assertTrue(analysis.analyse(sbom(new Component("root")), Map.of("categories", List.of())).findings().isEmpty());
        assertTrue(analysis.analyse(sbom(null), Map.of("categories", List.of("network-client"))).summary().contains("no root"));
        assertTrue(classifier.calls.isEmpty());
    }

    @Test void malformedFormsAreRejectedBeforeLookingUpDependencies() throws Exception {
        var classifier = new Classifier();
        var analysis = analysis(classifier);
        var invalid = new ArrayList<Map<String, Object>>(List.of(Map.of("categories", "network-client"),
                Map.of("categories", List.of("typo")), Map.of("categories", List.of(123)),
                Map.of("categories", List.of("network-client", "network-client")), Map.of("includeTests", "true"), Map.of("typo", true)));
        var nullValue = new LinkedHashMap<String, Object>();
        nullValue.put("categories", null);
        invalid.add(nullValue);
        invalid.add(Map.of("categories", Arrays.asList("network-client", null)));
        for (var form : invalid) assertThrows(IllegalArgumentException.class, () -> analysis.analyse(sbom(new Component("root")), form));
        assertTrue(classifier.calls.isEmpty());
    }

    @Test void interruptedClassificationAbortsInsteadOfContinuingThroughDependencies() throws Exception {
        var root = new Component("root");
        root.addDependency(new Component("pkg:npm/test@1.0.0"));
        var classifier = new Classifier() {
            @Override public Map<String, Object> data(String id) throws ServiceUnavailableException {
                Thread.currentThread().interrupt();
                throw new ServiceUnavailableException("interrupted");
            }
        };
        try {
            assertThrows(ServiceUnavailableException.class, () -> analysis(classifier).analyse(sbom(root), Map.of("categories", List.of("network-client"))));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally { Thread.interrupted(); }
    }

    @Test void lifecycleRegistrationAndProviderDependencyMatchTheSpiContract() throws Exception {
        var analysis = new UnexpectedFunctionalityAnalysis();
        assertThrows(ServiceUnavailableException.class, analysis::available);
        analysis.init(ComponentClassificationProviderTest.context(temporary, Map.of()));
        analysis.available();
        assertThrows(ServiceUnavailableException.class, () -> analysis.analyse(sbom(new Component("root")), Map.of("categories", List.of("network-client"))));
        var dependency = analysis.getDependencies().get(ComponentClassificationProvider.class.getName());
        assertTrue(dependency.test(new Version(1, 0, 0)));
        assertFalse(dependency.test(new Version(2, 0, 0)));
        assertTrue(ServiceLoader.load(Analysis.class).stream().anyMatch(provider -> provider.type() == UnexpectedFunctionalityAnalysis.class));
        assertFalse(analysis.id().contains("/"));
    }

    @Test void serviceRegistryWiresTheRealClassifierWithItsOwnSettingsAndCache() throws Exception {
        var artifact = TestPackages.copyArtifact(temporary, "npm/fs.realpath-1.0.0.tgz");
        String purl = "pkg:npm/fs.realpath@1.0.0";
        Path manifest = temporary.resolve("artifacts.json");
        new ObjectMapper().writeValue(manifest.toFile(), Map.of(purl, artifact.toString()));
        var services = Services.load(id -> ComponentClassificationProviderTest.context(temporary,
                id.equals(ComponentClassificationProvider.class.getName()) ? Map.of("artifacts", manifest.toString(), "offline", "true") : Map.of()), List.of());
        try {
            var analysis = services.analysisProviders().stream().filter(provider -> provider.id().equals(UnexpectedFunctionalityAnalysis.ID)).findFirst().orElseThrow();
            var root = new Component("root");
            root.addDependency(new Component(purl));
            var result = analysis.analyse(sbom(root), Map.of("categories", List.of("filesystem-read", "filesystem-write")));
            assertEquals(1, result.findings().size());
            assertEquals("filesystem-read", result.findings().get(0).values().get("functionality"));
            assertTrue(result.findings().get(0).values().get("evidence").toString().contains("fs::lstatSync"));
        } finally { services.close(); }
    }
    private static Map<String, Object> evidenceEntry(String reason, Map<String, Object> callsite) {
        return Map.of("category", "filesystem-read", "reason", reason, "callsite", callsite);
    }

    @Test void customReportUsesCallsiteFactsOncePerDependencyAndPreservesJsonFindings() throws Exception {
        var root = new Component("root");
        var dependency = new Component("pkg:npm/demo@1.0.0");
        root.addDependency(dependency);
        String explanation = "Filesystem metadata query, not proof of content reads.";
        var first = evidenceEntry("First original reason", Map.of("api", "fs::lstatSync", "caller", "realpathSync.start",
                "entry", "package/old.js", "line", 119, "column", 7, "sourceCallee", "fs.lstatSync", "detail", explanation,
                "limitations", "Lexical binding; reachability is unassessed."));
        var second = evidenceEntry("Second original reason", Map.of("api", "fs::readlinkSync", "caller", "realpathSync",
                "entry", "package/old.js", "line", 164, "column", 22, "sourceCallee", "fs.readlinkSync", "detail", explanation,
                "limitations", "Lexical binding; reachability is unassessed."));
        var classifier = new Classifier();
        classifier.answers.put(dependency.getId(), Map.of("categories", List.of("filesystem-read"), "evidence", List.of(first, second)));
        var analysis = analysis(classifier);
        var form = Map.<String, Object>of("categories", List.of("filesystem-read"));
        String report = analysis.getAnalysisReport(sbom(root), form);
        assertEquals(List.of(dependency.getId()), classifier.calls, "formatting must not classify a second time");
        assertTrue(report.contains("## `pkg:npm/demo@1.0.0`"));
        assertTrue(report.contains("### filesystem-read"));
        assertTrue(report.contains("| API | Caller | Package entry | Location | Source callee |"));
        assertTrue(report.contains("| `fs::lstatSync` | `realpathSync.start` | `package/old.js` | line 119:7 | `fs.lstatSync` |"));
        assertTrue(report.contains("| `fs::readlinkSync` | `realpathSync` | `package/old.js` | line 164:22 |"));
        assertEquals(1, report.split(java.util.regex.Pattern.quote(explanation), -1).length - 1);
        assertTrue(report.contains("Dependency path: `root` → `pkg:npm/demo@1.0.0`"));
        assertFalse(report.contains("First original reason"), "structured facts are rendered, rather than parsed prose");
        var result = analysis.analyse(sbom(root), form);
        assertEquals(1, result.findings().size());
        assertEquals("First original reason\n\nSecond original reason", result.findings().get(0).values().get("evidence"));
        assertEquals(2, result.findings().get(0).values().get("evidenceCount"));
        assertTrue(result.findings().get(0).values().values().stream().allMatch(value -> value instanceof String || value instanceof Number));
        classifier.calls.clear();
        assertTrue(analysis.getAnalysisReport(sbom(root), Map.of("categories", List.of())).contains("Select one or more"));
        assertTrue(classifier.calls.isEmpty(), "request-local report details must not survive another run");
    }

    @Test void reportRetainsJvmOverloadsMethodReferencesAndMissingSourceLines() throws Exception {
        var root = new Component("root");
        var dependency = new Component("pkg:maven/example/demo@1.0");
        root.addDependency(dependency);
        var fields = new LinkedHashMap<String, Object>();
        fields.put("api", "java.lang.Thread::sleep");
        fields.put("apiDescriptor", "(J)V");
        fields.put("caller", "fixture.Example::run");
        fields.put("callerDescriptor", "()V");
        fields.put("entry", "META-INF/versions/17/fixture/Example.class");
        fields.put("instruction", 7);
        fields.put("kind", "method-reference target (invokedynamic)");
        fields.put("detail", "First explanation");
        var other = new LinkedHashMap<>(fields);
        other.put("line", 23);
        other.put("detail", "Second explanation");
        var classifier = new Classifier();
        classifier.answers.put(dependency.getId(), Map.of("categories", List.of("filesystem-read"), "evidence", List.of(
                evidenceEntry("First reason", fields), evidenceEntry("Second reason", other))));
        String report = analysis(classifier).getAnalysisReport(sbom(root), Map.of("categories", List.of("filesystem-read")));
        assertTrue(report.contains("`java.lang.Thread::sleep` `(J)V` (method-reference target (invokedynamic))"));
        assertTrue(report.contains("`fixture.Example::run` `()V`"));
        assertTrue(report.contains("source line unavailable; instruction 7"));
        assertTrue(report.contains("line 23; instruction 7"));
        assertTrue(report.contains(" Explanation |"));
        assertTrue(report.contains("Explanation 1: First explanation"));
        assertTrue(report.contains("Explanation 2: Second explanation"));
    }

    @Test void reportSupportsLegacyReasonsAndShowsUnassessedDependenciesSeparately() throws Exception {
        var root = new Component("root");
        var dependency = new Component("pkg:npm/legacy@1.0.0");
        root.addDependency(dependency);
        root.addDependency(new Component("pkg:npm/failed@1.0.0"));
        var classifier = new Classifier();
        classifier.answers.put(dependency.getId(), classified("filesystem-read"));
        String report = analysis(classifier).getAnalysisReport(sbom(root), Map.of("categories", List.of("filesystem-read")));
        assertTrue(report.contains("| # | Callsite evidence |"));
        assertTrue(report.contains("| 1 | Callsite evidence for filesystem-read |"));
        assertTrue(report.contains("## functionality unassessed"));
        assertTrue(report.contains("Package download failed"));
        assertTrue(report.contains("INFO"));
        assertFalse(report.contains("| API |"), "legacy prose must not be reverse-parsed into invented facts");
    }

    @Test void packageTextCannotInjectMarkdownRowsOrBlocksIntoTheReport() throws Exception {
        var root = new Component("root");
        var dependency = new Component("pkg:npm/demo@1.0.0");
        root.addDependency(dependency);
        var fields = Map.<String, Object>of("api", "fs::read|File\n## injected", "caller", "caller|name",
                "entry", "package/<script>alert(1)</script>.js", "detail", "literal\n| fake | row |\r\n# forged");
        var classifier = new Classifier();
        classifier.answers.put(dependency.getId(), Map.of("categories", List.of("filesystem-read"),
                "evidence", List.of(evidenceEntry("reason", fields))));
        String report = analysis(classifier).getAnalysisReport(sbom(root), Map.of("categories", List.of("filesystem-read")));
        assertFalse(report.contains("\n## injected"));
        assertFalse(report.contains("\n| fake"));
        assertFalse(report.contains("\n# forged"));
        assertTrue(report.contains("fs::read\\|File ## injected"));
        assertTrue(report.contains("caller\\|name"));
        assertTrue(report.contains("`package/<script>alert(1)</script>.js`"), "package names stay text/code, never raw HTML rendering");
    }

}
