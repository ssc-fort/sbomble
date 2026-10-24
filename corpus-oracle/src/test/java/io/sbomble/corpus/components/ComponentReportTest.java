package io.sbomble.corpus.components;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Document;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ComponentReportTest {

    private static final Document DOCUMENT =
            Document.of(Path.of("corpus", "cdx#tool#repository.json")).orElseThrow();

    /** A document the reference implementation read no components of is not compared. */
    @Test
    void comparesNoDocumentTheReferenceImplementationReadNothingOf(@TempDir Path directory)
            throws IOException {
        Files.writeString(directory.resolve("cdx#tool#repository.json"), "{ this is not json");
        assertEquals(List.of(), ComponentReport.readings(Corpus.documents(directory)));
    }

    /**
     * A component the reference implementation read under several ids is read where sbomble holds any
     * of them: which locator each reader took is not what is being asked.
     */
    @Test
    void readsAComponentUnderAnyIdItCouldBeIdentifiedBy() {
        Reading reading = new Reading(DOCUMENT, List.of(Set.of("a", "b")), Set.of("b"));
        assertTrue(reading.agrees());
        assertEquals(List.of(), reading.missed());
        assertEquals(Set.of(), reading.extra());
    }
}
