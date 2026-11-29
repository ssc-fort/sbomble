package org.sscfort.functmapping.classifier.npm;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NpmPackageTest {
    @TempDir Path temporary;

    @Test void analysesPublishedFsRealpathTarball() throws Exception {
        var artifact = TestPackages.copyArtifact(temporary, "npm/fs.realpath-1.0.0.tgz");
        var findings = new NpmClassifier().analyse(artifact);
        assertTrue(findings.stream().anyMatch(f -> f.category() == FILESYSTEM_READ
                && f.reason().contains("fs::lstatSync") && f.reason().contains("package/old.js::realpathSync")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == FILESYSTEM_READ
                && f.reason().contains("fs::readlink") && f.reason().contains("package/old.js::realpath")));
        assertFalse(findings.stream().anyMatch(f -> f.category() == FILESYSTEM_WRITE));
        assertTrue(findings.stream().allMatch(f -> f.reason().contains("JavaScript callsite")));
    }
}
