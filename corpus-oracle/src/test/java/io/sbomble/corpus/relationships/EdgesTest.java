package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Corpus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EdgesTest {

    private static final String HEAD =
            "\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"version\": 1";

    private static final String SUBJECT = """
            "metadata": {"component": {"type": "application", "name": "subject", "version": "1.0",
                                       "purl": "pkg:maven/org.example/subject@1.0"}}""";

    private static final String SPDX_HEAD = """
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "t", "documentNamespace": "http://example.com/t",
            "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: t"]}""";

    /** The edges sbomble holds, written as {@code from -> to} and in one order whatever order they came in. */
    private static Set<String> edges(Path directory, String name, String json) throws IOException {
        Files.writeString(directory.resolve(name), json);
        Set<String> written = new TreeSet<>();
        for (Edge edge : Edges.sbomble(Corpus.documents(directory).get(0))) {
            written.add(edge.from() + " -> " + edge.to());
        }
        return written;
    }

    private static Set<String> cycloneDx(Path directory, String json) throws IOException {
        return edges(directory, "cdx#tool#repository.json", json);
    }

    private static Set<String> spdx(Path directory, String json) throws IOException {
        return edges(directory, "spdx#tool#repository.json", json);
    }

    @Test
    void holdsADependencyOfACycloneDxGraph(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/a@1.0",
                        "pkg:maven/org.example/a@1.0 -> pkg:maven/org.example/b@2.0"),
                cycloneDx(directory, """
                {%s, %s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "b", "version": "2.0", "bom-ref": "ref-b",
                     "purl": "pkg:maven/org.example/b@2.0"}],
                 "dependencies": [
                    {"ref": "pkg:maven/org.example/subject@1.0", "dependsOn": ["ref-a"]},
                    {"ref": "ref-a", "dependsOn": ["ref-b"]}]}""".formatted(HEAD, SUBJECT)));
    }

    /** Nesting is held as a dependency where the document states no graph. */
    @Test
    void holdsTheNestingOfADocumentWithoutAGraph(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pkg:maven/org.example/a@1.0 -> pkg:maven/org.example/b@2.0",
                        "pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/a@1.0"),
                cycloneDx(directory, """
                {%s, %s, "components": [
                    {"type": "library", "name": "a", "version": "1.0",
                     "purl": "pkg:maven/org.example/a@1.0",
                     "components": [{"type": "library", "name": "b", "version": "2.0",
                                     "purl": "pkg:maven/org.example/b@2.0"}]}]}"""
                        .formatted(HEAD, SUBJECT)));
    }

    /**
     * The nesting of a document that states a graph as well is not held. The nested component is then
     * reachable from nothing, so the root is given an edge to it -- an edge the document never states.
     */
    @Test
    void holdsNoNestingWhereTheDocumentStatesAGraph(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/a@1.0",
                        "pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/b@2.0"),
                cycloneDx(directory, """
                {%s, %s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0",
                     "components": [{"type": "library", "name": "b", "version": "2.0",
                                     "purl": "pkg:maven/org.example/b@2.0"}]}],
                 "dependencies": [
                    {"ref": "pkg:maven/org.example/subject@1.0", "dependsOn": ["ref-a"]}]}"""
                        .formatted(HEAD, SUBJECT)));
    }

    /**
     * An edge whose source is a reference the document does not declare. The component it resolves to
     * is a placeholder, which is in the model and is not an imported component.
     */
    @Test
    void holdsAnEdgeFromAReferenceTheDocumentDoesNotDeclare(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("ref-undeclared -> pkg:maven/org.example/a@1.0",
                        "pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/a@1.0"),
                cycloneDx(directory, """
                {%s, %s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"}],
                 "dependencies": [{"ref": "ref-undeclared", "dependsOn": ["ref-a"]}]}"""
                        .formatted(HEAD, SUBJECT)));
    }

    /**
     * A document that lists a component twice and depends on the second entry: the edge is recorded on
     * the duplicate, which carries the id of the component it duplicates.
     */
    @Test
    void holdsAnEdgeRecordedOnADuplicateOfAComponent(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pkg:maven/org.example/a@1.0 -> pkg:maven/org.example/b@2.0",
                        "pkg:maven/org.example/subject@1.0 -> pkg:maven/org.example/a@1.0"),
                cycloneDx(directory, """
                {%s, %s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a-1",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a-2",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "b", "version": "2.0", "bom-ref": "ref-b",
                     "purl": "pkg:maven/org.example/b@2.0"}],
                 "dependencies": [
                    {"ref": "pkg:maven/org.example/subject@1.0", "dependsOn": ["ref-a-1"]},
                    {"ref": "ref-a-2", "dependsOn": ["ref-b"]}]}""".formatted(HEAD, SUBJECT)));
    }

    @Test
    void holdsNothingOfADocumentSbombleCannotRead(@TempDir Path directory) throws Exception {
        assertEquals(Set.of(), cycloneDx(directory, "{ this is not json"));
    }

    @Test
    void holdsAnSpdxDependency(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pseudoid:component:a@1.0 -> pseudoid:component:b@2.0"),
                spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-a",
                     "relationshipType": "DESCRIBES"},
                    {"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b",
                     "relationshipType": "DEPENDS_ON"}]}""".formatted(SPDX_HEAD)));
    }

    /** Containment is held as a dependency, which is what the relationships pass is to measure. */
    @Test
    void holdsSpdxContainmentAsADependency(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pseudoid:component:a@1.0 -> pseudoid:component:b@2.0"),
                spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-a",
                     "relationshipType": "DESCRIBES"},
                    {"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b",
                     "relationshipType": "CONTAINS"}]}""".formatted(SPDX_HEAD)));
    }

    /** An inverse type is held the other way round. */
    @Test
    void holdsAnInverseSpdxRelationshipTheOtherWayRound(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pseudoid:component:b@2.0 -> pseudoid:component:a@1.0"),
                spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-b",
                     "relationshipType": "DESCRIBES"},
                    {"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b",
                     "relationshipType": "DEPENDENCY_OF"}]}""".formatted(SPDX_HEAD)));
    }

    /**
     * A type sbomble maps nothing of leaves the package reachable from nothing, so the root is given an
     * edge to it.
     */
    @Test
    void holdsNoEdgeForATypeItDoesNotMap(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pseudoid:component:a@1.0 -> pseudoid:component:b@2.0"),
                spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-a",
                     "relationshipType": "DESCRIBES"},
                    {"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b",
                     "relationshipType": "GENERATED_FROM"}]}""".formatted(SPDX_HEAD)));
    }
}
