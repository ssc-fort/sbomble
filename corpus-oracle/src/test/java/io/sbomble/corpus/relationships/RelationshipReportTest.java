package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Document;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RelationshipReportTest {

    private static final Document DOCUMENT =
            Document.of(Path.of("corpus", "spdx#tool#repository.json")).orElseThrow();

    private static final Endpoint A = new Endpoint.Component("SPDXRef-a", Set.of("a"));
    private static final Endpoint B = new Endpoint.Component("SPDXRef-b", Set.of("b"));

    /** A reading of these relationships, sbomble holding these edges. */
    private static Reading reading(List<Stated> stated, Edge... edges) {
        return new Reading(DOCUMENT, stated, Set.of(edges));
    }

    @Test
    void countsWhatBecameOfTheRelationshipsOfADocument() {
        Reading reading = reading(List.of(new Stated("DEPENDS_ON", A, B),
                        new Stated("CONTAINS", A, B),
                        new Stated("GENERATES", A, B),
                        new Stated("DEPENDS_ON", A, new Endpoint.File("SPDXRef-f"))),
                new Edge("a", "b"));
        assertEquals(Map.of(Treatment.PRESERVED, 1, Treatment.COLLAPSED, 1,
                        Treatment.UNMAPPED_TYPE, 1, Treatment.UNREACHABLE_FILE, 1),
                RelationshipReport.treatments(reading));
    }

    /** A line names the document, the type, and both ends as reference and ids. */
    @Test
    void writesARelationshipToALineOfTheFileOfItsTreatment() {
        Reading reading = reading(List.of(new Stated("DEPENDS_ON", A, B),
                new Stated("CONTAINS", A, B)), new Edge("a", "b"));
        assertEquals("corpus/spdx#tool#repository.json\tDEPENDS_ON\tSPDXRef-a\ta\tSPDXRef-b\tb\n",
                RelationshipReport.lines(RelationshipReport.treated(List.of(reading)), Treatment.PRESERVED));
        assertEquals("corpus/spdx#tool#repository.json\tCONTAINS\tSPDXRef-a\ta\tSPDXRef-b\tb\n",
                RelationshipReport.lines(RelationshipReport.treated(List.of(reading)), Treatment.COLLAPSED));
    }

    /** An end that is not a component has no ids, so the line says what kind of end it is. */
    @Test
    void writesTheKindOfAnEndThatHasNoIds() {
        Reading reading = reading(List.of(
                new Stated("CONTAINS", A, new Endpoint.Snippet("SPDXRef-s"))));
        assertEquals("corpus/spdx#tool#repository.json\tCONTAINS\tSPDXRef-a\ta\tSPDXRef-s\tsnippet\n",
                RelationshipReport.lines(RelationshipReport.treated(List.of(reading)), Treatment.UNREACHABLE_FILE));
    }

    /** A component of several ids is written under every one of them, as the comparison reads it. */
    @Test
    void writesEveryIdAnEndCouldBeIdentifiedBy() {
        Endpoint two = new Endpoint.Component("SPDXRef-b", new java.util.LinkedHashSet<>(
                List.of("b", "b-by-its-cpe")));
        Reading reading = reading(List.of(new Stated("DEPENDS_ON", A, two)), new Edge("a", "b"));
        assertTrue(RelationshipReport.lines(RelationshipReport.treated(List.of(reading)), Treatment.PRESERVED)
                .endsWith("\tSPDXRef-b\tb | b-by-its-cpe\n"));
    }

    @Test
    void writesTheInventedEdgesADocumentAndAnEdgeToALine() {
        Reading reading = reading(List.of(new Stated("DEPENDS_ON", A, B)),
                new Edge("a", "b"), new Edge("a", "c"));
        assertEquals("corpus/spdx#tool#repository.json\ta\tc\n",
                RelationshipReport.invented(List.of(reading)));
    }

    @Test
    void namesTheFileOfATreatmentAfterIt() {
        assertEquals("unreachable-placeholder.txt",
                RelationshipReport.fileName(Treatment.UNREACHABLE_PLACEHOLDER));
    }

    /** A document that states a relationship an edge could hold and yields none read nothing. */
    @Test
    void countsTheDocumentsSbombleHoldsNoEdgeFor() {
        Reading silent = reading(List.of(new Stated("DEPENDS_ON", A, B)));
        Reading read = reading(List.of(new Stated("DEPENDS_ON", A, B)), new Edge("a", "b"));
        assertEquals(1, RelationshipReport.silent(List.of(silent, read)));
    }

    /**
     * A document whose every relationship has an end the comparison cannot reach gives sbomble nothing
     * to hold, so holding nothing is not it reading nothing.
     */
    @Test
    void countsNoDocumentThatStatesOnlyRelationshipsAnEdgeCouldNotHold() {
        Reading files = reading(List.of(new Stated("CONTAINS", A, new Endpoint.File("SPDXRef-f")),
                new Stated("DESCRIBES", new Endpoint.Subject("SPDXRef-DOCUMENT"), A)));
        assertEquals(0, RelationshipReport.silent(List.of(files)));
    }

    /** The summary counts the treatments, and the types and tools they were given to. */
    @Test
    void summarisesWhatBecameOfTheRelationshipsByTypeAndByTool() {
        Reading reading = reading(List.of(new Stated("DEPENDS_ON", A, B),
                new Stated("CONTAINS", A, B)), new Edge("a", "b"));
        String summary = RelationshipReport.summary(List.of(DOCUMENT), List.of(reading), RelationshipReport.treated(List.of(reading)));
        assertTrue(summary.contains("1 of 1 documents state a relationship"), summary);
        assertTrue(summary.contains("2 relationships stated"), summary);
        assertTrue(summary.contains("preserved"), summary);
        assertTrue(summary.contains("spdx DEPENDS_ON"), summary);
        assertTrue(summary.contains("spdx tool CONTAINS"), summary);
    }

    /** A document the reference implementation read no relationships of is not compared. */
    @Test
    void comparesNoDocumentTheReferenceImplementationReadNoRelationshipsOf(@TempDir Path directory)
            throws IOException {
        Files.writeString(directory.resolve("spdx#tool#repository.json"), "{ this is not json");
        assertEquals(List.of(), RelationshipReport.readings(Corpus.documents(directory)));
    }
}
