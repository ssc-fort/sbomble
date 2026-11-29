package org.sscfort.functmapping.classifier.py;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PythonPackageTest {
    @TempDir Path temporary;

    @ParameterizedTest
    @ValueSource(strings = {"backoff-2.2.1-py3-none-any.whl", "backoff-2.2.1.tar.gz"})
    void analysesPublishedBackoffDistributions(String name) throws Exception {
        var artifact = TestPackages.copyArtifact(temporary, "py/" + name);
        var findings = new PyClassifier().analyse(artifact);
        assertTrue(findings.stream().anyMatch(f -> f.category() == CONCURRENCY_SCHEDULING
                && f.reason().contains("time::sleep") && f.reason().contains("backoff/_sync.py::")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == CONCURRENCY_SCHEDULING
                && f.reason().contains("asyncio::sleep") && f.reason().contains("backoff/_async.py::")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == LOGGING_OBSERVABILITY
                && f.reason().contains("logging::getLogger") && f.reason().contains("backoff/_common.py::")));
        assertTrue(findings.stream().allMatch(f -> f.reason().contains("Python callsite")
                && f.reason().contains("line ") && f.reason().contains("column ")));
    }
}
