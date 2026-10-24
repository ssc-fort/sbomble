package io.sbomble.corpus.acceptance;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Document;
import io.sbomble.corpus.Rejected;
import io.sbomble.corpus.SBOMReaders;
import io.sbomble.corpus.Verdict;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * One case per document of the corpus: sbomble reads every document the reference implementation of
 * its standard reads.
 *
 * <p>When the reference implementation rejects a document there is nothing to conform, so the case is skipped rather than passed.</p>
 *
 * <p>The corpus is not part of this project. Point the system property {@code corpus} at an
 * extracted copy to run this; without it every case is skipped.</p>
 */
class AcceptanceTest {

    @EnabledIf("corpusAvailable")
    @ParameterizedTest(name = "{0}")
    @MethodSource("documents")
    void sbombleReadsWhatTheOracleReads(Document document) {
        assumeTrue(SBOMReaders.oracle(document).accepted());
        Verdict sbomble = SBOMReaders.sbomble(document);
        assertTrue(sbomble.accepted(), () -> reason(sbomble));
    }

    /** Every document of the corpus, named by its path relative to the root. */
    static Stream<Named<Document>> documents() throws IOException {
        Path root = corpus();
        return Corpus.documents(root).stream()
                .map(document -> Named.of(root.relativize(document.path()).toString(), document));
    }

    static boolean corpusAvailable() {
        return corpus() != null;
    }

    /** The corpus path from system property */
    private static Path corpus() {
        String property = System.getProperty("corpus");
        if (property == null || property.isBlank() || "${corpus}".equals(property)) {
            return null;
        }
        Path root = Path.of(property);
        return Files.isDirectory(root) ? root : null;
    }

    private static String reason(Verdict verdict) {
        return verdict instanceof Rejected rejected ? rejected.reason() : "";
    }
}
