package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Corpus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

class StatementsTest {

    private static final String HEAD =
            "\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"version\": 1";

    private static final String SPDX_HEAD = """
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "t", "documentNamespace": "http://example.com/t",
            "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: t"]}""";

    private static List<Stated> cycloneDx(Path directory, String json) throws IOException {
        Files.writeString(directory.resolve("cdx#tool#repository.json"), json);
        return Statements.cycloneDx(Corpus.documents(directory).get(0));
    }

    private static List<Stated> spdx(Path directory, String json) throws IOException {
        Files.writeString(directory.resolve("spdx#tool#repository.json"), json);
        return Statements.spdx(Corpus.documents(directory).get(0));
    }

    /** A relationship as this test states it: a type and the two ends, by reference and ids. */
    private static List<String> written(List<Stated> stated) {
        List<String> written = new ArrayList<>();
        for (Stated relationship : stated) {
            written.add(relationship.type() + " " + written(relationship.from()) + " -> "
                    + written(relationship.to()));
        }
        return written;
    }

    private static String written(Endpoint end) {
        String kind = end.getClass().getSimpleName();
        if (end instanceof Endpoint.Component component) {
            return kind + "(" + new java.util.TreeSet<>(component.ids()) + ")";
        }
        return kind + "(" + end.reference() + ")";
    }

    @Test
    void statesADependencyOfACycloneDxGraph(@TempDir Path directory) throws Exception {
        assertEquals(List.of("dependsOn Component([pkg:maven/org.example/a@1.0])"
                        + " -> Component([pkg:maven/org.example/b@2.0])"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "b", "version": "2.0", "bom-ref": "ref-b",
                     "purl": "pkg:maven/org.example/b@2.0"}],
                 "dependencies": [{"ref": "ref-a", "dependsOn": ["ref-b"]}]}""".formatted(HEAD))));
    }

    /** A reference that matches no bom-ref is resolved by purl, as sbomble resolves it. */
    @Test
    void statesADependencyWhoseReferenceIsAPurl(@TempDir Path directory) throws Exception {
        assertEquals(List.of("dependsOn Component([pkg:maven/org.example/a@1.0])"
                        + " -> Component([pkg:maven/org.example/b@2.0])"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "b", "version": "2.0", "bom-ref": "ref-b",
                     "purl": "pkg:maven/org.example/b@2.0"}],
                 "dependencies": [{"ref": "pkg:maven/org.example/a@1.0",
                                   "dependsOn": ["pkg:maven/org.example/b@2.0"]}]}"""
                        .formatted(HEAD))));
    }

    @Test
    void statesAProvidedDependency(@TempDir Path directory) throws Exception {
        assertEquals(List.of("provides Component([pkg:maven/org.example/a@1.0])"
                        + " -> Component([pkg:maven/org.example/b@2.0])"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"},
                    {"type": "library", "name": "b", "version": "2.0", "bom-ref": "ref-b",
                     "purl": "pkg:maven/org.example/b@2.0"}],
                 "dependencies": [{"ref": "ref-a", "provides": ["ref-b"]}]}""".formatted(HEAD))));
    }

    @Test
    void statesTheNestingOfACycloneDxComponent(@TempDir Path directory) throws Exception {
        assertEquals(List.of("components Component([pkg:maven/org.example/a@1.0])"
                        + " -> Component([pkg:maven/org.example/b@2.0])"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0",
                     "purl": "pkg:maven/org.example/a@1.0",
                     "components": [{"type": "library", "name": "b", "version": "2.0",
                                     "purl": "pkg:maven/org.example/b@2.0"}]}]}""".formatted(HEAD))));
    }

    /** A reference the document declares no end for is an end of its own, named as it was written. */
    @Test
    void statesADependencyOnAnUndeclaredReference(@TempDir Path directory) throws Exception {
        assertEquals(List.of("dependsOn Component([pkg:maven/org.example/a@1.0])"
                        + " -> Unresolved(ref-gone)"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"}],
                 "dependencies": [{"ref": "ref-a", "dependsOn": ["ref-gone"]}]}""".formatted(HEAD))));
    }

    @Test
    void statesADependencyOnAService(@TempDir Path directory) throws Exception {
        assertEquals(List.of("dependsOn Component([pkg:maven/org.example/a@1.0])"
                        + " -> Service(ref-s)"),
                written(cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0", "bom-ref": "ref-a",
                     "purl": "pkg:maven/org.example/a@1.0"}],
                 "services": [{"bom-ref": "ref-s", "name": "s"}],
                 "dependencies": [{"ref": "ref-a", "dependsOn": ["ref-s"]}]}""".formatted(HEAD))));
    }

    @Test
    void statesNothingOfADocumentTheReferenceImplementationCannotRead(@TempDir Path directory)
            throws Exception {
        assertEquals(List.of(), cycloneDx(directory, "{ this is not json"));
    }

    @Test
    void statesASpdxDependencyAsTheDocumentStatesIt(@TempDir Path directory) throws Exception {
        assertEquals(List.of("DEPENDS_ON Component([pseudoid:component:a@1.0])"
                        + " -> Component([pseudoid:component:b@2.0])"),
                written(spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-a",
                                    "relatedSpdxElement": "SPDXRef-b",
                                    "relationshipType": "DEPENDS_ON"}]}""".formatted(SPDX_HEAD))));
    }

    /** Containment is stated as containment, whatever sbomble makes of it. */
    @Test
    void statesSpdxContainmentAsContainment(@TempDir Path directory) throws Exception {
        assertEquals(List.of("CONTAINS Component([pseudoid:component:a@1.0])"
                        + " -> Component([pseudoid:component:b@2.0])"),
                written(spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-a",
                                    "relatedSpdxElement": "SPDXRef-b",
                                    "relationshipType": "CONTAINS"}]}""".formatted(SPDX_HEAD))));
    }

    /** The document is an end, and not a package: this is the relationship that names the subject. */
    @Test
    void statesWhatTheSpdxDocumentDescribes(@TempDir Path directory) throws Exception {
        assertEquals(List.of("DESCRIBES Subject(SPDXRef-DOCUMENT)"
                        + " -> Component([pseudoid:component:a@1.0])"),
                written(spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
                                    "relatedSpdxElement": "SPDXRef-a",
                                    "relationshipType": "DESCRIBES"}]}""".formatted(SPDX_HEAD))));
    }

    /** A file end is a file end, which is what makes it a relationship the comparison cannot reach. */
    @Test
    void statesARelationshipWhoseEndIsAFile(@TempDir Path directory) throws Exception {
        assertEquals(List.of("CONTAINS Component([pseudoid:component:a@1.0]) -> File(SPDXRef-f)"),
                written(spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"}],
                 "files": [{"SPDXID": "SPDXRef-f", "fileName": "./f.c",
                            "checksums": [{"algorithm": "SHA1",
                                           "checksumValue": "0000000000000000000000000000000000000000"}]}],
                 "relationships": [{"spdxElementId": "SPDXRef-a",
                                    "relatedSpdxElement": "SPDXRef-f",
                                    "relationshipType": "CONTAINS"}]}""".formatted(SPDX_HEAD))));
    }

    /** A type sbomble maps nothing of is read like any other: what it is read for is to be counted. */
    @Test
    void statesATypeSbombleDoesNotMap(@TempDir Path directory) throws Exception {
        assertEquals(List.of("GENERATED_FROM Component([pseudoid:component:a@1.0])"
                        + " -> Component([pseudoid:component:b@2.0])"),
                written(spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION"},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-a",
                                    "relatedSpdxElement": "SPDXRef-b",
                                    "relationshipType": "GENERATED_FROM"}]}""".formatted(SPDX_HEAD))));
    }

    @Test
    void statesNothingOfAnSpdxDocumentTheReferenceImplementationCannotRead(@TempDir Path directory)
            throws Exception {
        assertEquals(List.of(), spdx(directory, "{ this is not json"));
    }

    /** A package of several cpes carries the id each of them would give, as the components pass does. */
    @Test
    void statesAPackageEndUnderEveryIdItCouldBeIdentifiedBy(@TempDir Path directory) throws Exception {
        List<Stated> stated = spdx(directory, """
                {%s, "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a-b", "versionInfo": "1.0",
                     "downloadLocation": "NOASSERTION",
                     "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                       "referenceLocator": "cpe:2.3:a:example:a-b:1.0:*:*:*:*:*:*:*"},
                                      {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                       "referenceLocator": "cpe:2.3:a:example:a_b:1.0:*:*:*:*:*:*:*"}]},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                     "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-a",
                                    "relatedSpdxElement": "SPDXRef-b",
                                    "relationshipType": "DEPENDS_ON"}]}""".formatted(SPDX_HEAD));
        assertEquals(1, stated.size());
        assertEquals(Set.of("cpe:2.3:a:example:a-b:1.0:*:*:*:*:*:*:*",
                        "cpe:2.3:a:example:a_b:1.0:*:*:*:*:*:*:*"),
                ((Endpoint.Component) stated.get(0).from()).ids());
    }
}
