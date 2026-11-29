package org.sscfort.functmapping.classifier.jvm;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.internal.TestPackages;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MavenPackageTest {
    @TempDir Path temporary;

    @Test void analysesPublishedCommonsLangJar() throws Exception {
        var artifact = TestPackages.copyArtifact(temporary, "jvm/commons-lang3-3.18.0.jar");
        var findings = new JvmClassifier(17).analyse(artifact);
        assertTrue(findings.stream().anyMatch(f -> f.category() == SERIALIZATION
                && f.reason().contains("java.io.ObjectInputStream::readObject")
                && f.reason().contains("org.apache.commons.lang3.SerializationUtils::deserialize")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == SERIALIZATION
                && f.reason().contains("java.io.ObjectOutputStream::writeObject")
                && f.reason().contains("org.apache.commons.lang3.SerializationUtils::serialize")));
        assertFalse(findings.stream().anyMatch(f -> f.category() == STRUCTURED_DATA
                && f.reason().contains("org.apache.commons.lang3.SerializationUtils")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == REFLECTION_DYNAMIC_LOADING
                && f.reason().contains("java.lang.reflect.Method::invoke")));
        assertTrue(findings.stream().anyMatch(f -> f.category() == CONCURRENCY_SCHEDULING
                && f.reason().contains("method-reference target (invokedynamic)")
                && f.reason().contains("java.lang.Thread::sleep")
                && f.reason().contains("org.apache.commons.lang3.ThreadUtils::sleep")));
    }
}
