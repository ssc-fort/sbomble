package org.sscfort.functmapping.classifier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class CallsiteEvidenceTest {
    @TempDir Path temporary;

    @Test void retainsJvmDescriptorsAndBytecodeLocationWithoutChangingTheReason() throws Exception {
        var input = TestPackages.copyArtifact(temporary, "jvm/commons-lang3-3.18.0.jar");
        var finding = new FunctionalityAnalyser().analyse(input).stream()
                .filter(f -> f.category() == FunctionalityCategory.SERIALIZATION
                        && f.callsite().api().equals("java.io.ObjectInputStream::readObject")
                        && f.callsite().caller().contains("SerializationUtils::deserialize")).findFirst().orElseThrow();
        var callsite = finding.callsite();
        assertEquals("JVM", callsite.language());
        assertEquals("()Ljava/lang/Object;", callsite.apiDescriptor());
        assertTrue(callsite.caller().contains("SerializationUtils::deserialize"));
        assertNotNull(callsite.callerDescriptor());
        assertEquals("org/apache/commons/lang3/SerializationUtils.class", callsite.entry());
        assertNotNull(callsite.line());
        assertNotNull(callsite.instruction());
        assertNull(callsite.column());
        assertTrue(finding.reason().contains("descriptor `()Ljava/lang/Object;`"));
        assertTrue(finding.reason().contains(callsite.detail()));
    }

    @Test void retainsPythonModulePositionAndOriginalCallee() throws Exception {
        var input = TestPackages.copyArtifact(temporary, "py/backoff-2.2.1-py3-none-any.whl");
        var finding = new FunctionalityAnalyser().analyse(input).stream()
                .filter(f -> f.callsite().api().equals("time::sleep")).findFirst().orElseThrow();
        var callsite = finding.callsite();
        assertEquals("Python", callsite.language());
        assertEquals("backoff/_sync.py", callsite.entry());
        assertTrue(callsite.line() > 0);
        assertTrue(callsite.column() > 0);
        assertEquals("time.sleep", callsite.sourceCallee());
        assertFalse(callsite.caller().isBlank());
        assertNotNull(callsite.limitations());
        assertNull(callsite.instruction());
        assertTrue(finding.reason().contains(callsite.limitations()));
    }

    @Test void retainsJavascriptScopeAndPackageMember() throws Exception {
        var input = TestPackages.copyArtifact(temporary, "npm/fs.realpath-1.0.0.tgz");
        var finding = new FunctionalityAnalyser().analyse(input).stream()
                .filter(f -> f.callsite().api().equals("fs::lstatSync") && f.callsite().line() == 119).findFirst().orElseThrow();
        var callsite = finding.callsite();
        assertEquals("JavaScript", callsite.language());
        assertEquals("realpathSync.start", callsite.caller());
        assertEquals("package/old.js", callsite.entry());
        assertEquals(7, callsite.column());
        assertEquals("fs.lstatSync", callsite.sourceCallee());
        assertNull(callsite.apiDescriptor());
    }

    @Test void reasonOnlyMappingsRemainSupported() {
        var mapping = new FunctionalityMapping(FunctionalityCategory.FILESYSTEM_READ, "Legacy evidence");
        assertEquals("Legacy evidence", mapping.reason());
        assertNull(mapping.callsite());
    }
}
