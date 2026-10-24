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

class InventoryTest {

    private static List<Set<String>> cycloneDx(Path directory, String json) throws IOException {
        Path file = directory.resolve("cdx#tool#repository.json");
        Files.writeString(file, json);
        Document document = Corpus.documents(directory).get(0);
        return Inventory.cycloneDx(document);
    }

    private static final String HEAD = "\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.5\", \"version\": 1";

    /** Without a purl the id is the name the document qualifies with its group, as the parser does. */
    @Test
    void readsAComponentByItsGroupAndName(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pseudoid:component:org.example:a@1.0")), cycloneDx(directory, """
                {%s, "components": [{"type": "library", "group": "org.example",
                                     "name": "a", "version": "1.0"}]}""".formatted(HEAD)));
    }

    @Test
    void readsANestedComponent(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pkg:maven/org.example/a@1.0"),
                        Set.of("pkg:maven/org.example/b@2.0")),
                cycloneDx(directory, """
                {%s, "components": [{"type": "library", "name": "a", "version": "1.0",
                                     "purl": "pkg:maven/org.example/a@1.0",
                                     "components": [{"type": "library", "name": "b", "version": "2.0",
                                                     "purl": "pkg:maven/org.example/b@2.0"}]}]}"""
                        .formatted(HEAD)));
    }

    /** One component listed twice is one component. */
    @Test
    void readsAComponentListedTwiceOnce(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pkg:maven/org.example/a@1.0")), cycloneDx(directory, """
                {%s, "components": [
                    {"type": "library", "name": "a", "version": "1.0",
                     "purl": "pkg:maven/org.example/a@1.0", "bom-ref": "a?package-id=1"},
                    {"type": "library", "name": "a", "version": "1.0",
                     "purl": "pkg:maven/org.example/a@1.0", "bom-ref": "a?package-id=2"}]}"""
                        .formatted(HEAD)));
    }

    /**
     * Two components of one generated id are two components, as the model holds them: the name is not
     * an identity, so the second listing is numbered rather than merged.
     */
    @Test
    void readsAComponentListedTwiceByNameTwice(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pseudoid:component:lib.rs"),
                        Set.of("pseudoid:component:lib.rs:2")),
                cycloneDx(directory, """
                {%s, "components": [{"type": "file", "name": "lib.rs"},
                                    {"type": "file", "name": "lib.rs"}]}""".formatted(HEAD)));
    }

    /** The subject of the document is not something the document inventories. */
    @Test
    void readsNothingOfTheSubject(@TempDir Path directory) throws Exception {
        assertEquals(List.of(), cycloneDx(directory, """
                {%s, "metadata": {"component": {"type": "application", "name": "subject",
                                                "version": "1.0",
                                                "purl": "pkg:maven/org.example/subject@1.0"}}}"""
                        .formatted(HEAD)));
    }

    private static List<Set<String>> spdx(Path directory, String json) throws IOException {
        Files.writeString(directory.resolve("spdx#tool#repository.json"), json);
        return Inventory.spdx(Corpus.documents(directory).get(0));
    }

    private static final String SPDX_HEAD = """
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "t", "documentNamespace": "http://example.com/t",
            "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: t"]}""";

    @Test
    void readsAPackageByThePurlOfItsExternalReference(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pkg:maven/org.example/a@1.0")), spdx(directory, """
                {%s, "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                 "downloadLocation": "NOASSERTION",
                 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                   "referenceLocator": "pkg:maven/org.example/a@1.0"}]}]}"""
                        .formatted(SPDX_HEAD)));
    }

    @Test
    void readsAPackageWithoutAPurlByItsNameAndVersion(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pseudoid:component:b@2.0")), spdx(directory, """
                {%s, "packages": [{"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0",
                 "downloadLocation": "NOASSERTION"}]}""".formatted(SPDX_HEAD)));
    }

    /** A purl beside a cpe is no alternative: the rule takes the purl, so the cpe is not an id. */
    @Test
    void readsThePurlBeforeTheCpe(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("pkg:maven/org.example/a@1.0")), spdx(directory, """
                {%s, "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                 "downloadLocation": "NOASSERTION",
                 "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                   "referenceLocator": "cpe:2.3:a:example:a:1.0:*:*:*:*:*:*:*"},
                                  {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                   "referenceLocator": "pkg:maven/org.example/a@1.0"}]}]}"""
                        .formatted(SPDX_HEAD)));
    }

    /**
     * A package carrying several cpes could be identified by any of them: the rule takes the first the
     * reader is offered, and the store does not answer in the order the document wrote them.
     */
    @Test
    void readsAPackageOfSeveralCpesUnderEveryOneOfThem(@TempDir Path directory) throws Exception {
        assertEquals(List.of(Set.of("cpe:2.3:a:example:a-b:1.0:*:*:*:*:*:*:*",
                        "cpe:2.3:a:example:a_b:1.0:*:*:*:*:*:*:*")),
                spdx(directory, """
                {%s, "packages": [{"SPDXID": "SPDXRef-a", "name": "a-b", "versionInfo": "1.0",
                 "downloadLocation": "NOASSERTION",
                 "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                   "referenceLocator": "cpe:2.3:a:example:a-b:1.0:*:*:*:*:*:*:*"},
                                  {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                   "referenceLocator": "cpe:2.3:a:example:a_b:1.0:*:*:*:*:*:*:*"}]}]}"""
                        .formatted(SPDX_HEAD)));
    }

    @Test
    void readsNothingFromADocumentTheReferenceImplementationCannotRead(@TempDir Path directory)
            throws Exception {
        assertEquals(List.of(), cycloneDx(directory, "{ this is not json"));
    }

    private static Set<String> sbombleCycloneDx(Path directory, String json) throws IOException {
        Files.writeString(directory.resolve("cdx#tool#repository.json"), json);
        return Inventory.sbomble(Corpus.documents(directory).get(0));
    }

    private static Set<String> sbombleSpdx(Path directory, String json) throws IOException {
        Files.writeString(directory.resolve("spdx#tool#repository.json"), json);
        return Inventory.sbomble(Corpus.documents(directory).get(0));
    }

    /** The subject of a CycloneDX document is not something the implementation offers. */
    @Test
    void sbombleReadsNothingOfTheCycloneDxSubject(@TempDir Path directory) throws Exception {
        assertEquals(Set.of(), sbombleCycloneDx(directory, """
                {%s, "metadata": {"component": {"type": "application", "name": "subject",
                                                "version": "1.0",
                                                "purl": "pkg:maven/org.example/subject@1.0"}}}"""
                        .formatted(HEAD)));
    }

    /**
     * A subject the document also lists among its components is a component it inventories, which is
     * how cdxgen writes the project a document is about.
     */
    @Test
    void sbombleReadsASubjectTheDocumentAlsoListsAsAComponent(@TempDir Path directory)
            throws Exception {
        assertEquals(Set.of("pkg:maven/org.example/subject@1.0"), sbombleCycloneDx(directory, """
                {%s, "metadata": {"component": {"type": "application", "name": "subject",
                                                "version": "1.0",
                                                "purl": "pkg:maven/org.example/subject@1.0"}},
                 "components": [{"type": "application", "name": "subject", "version": "1.0",
                                 "purl": "pkg:maven/org.example/subject@1.0"}]}"""
                        .formatted(HEAD)));
    }

    /** The package an SPDX document describes is a package like any other. */
    @Test
    void sbombleReadsTheSpdxSubject(@TempDir Path directory) throws Exception {
        assertEquals(Set.of("pseudoid:component:a@1.0"), sbombleSpdx(directory, """
                {%s, "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                 "downloadLocation": "NOASSERTION"}],
                 "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
                                    "relatedSpdxElement": "SPDXRef-a",
                                    "relationshipType": "DESCRIBES"}]}""".formatted(SPDX_HEAD)));
    }

    /** A root sbomble made up because the document described nothing is not a component it read. */
    @Test
    void sbombleReadsNothingOfARootItGenerated(@TempDir Path directory) throws Exception {
        assertEquals(Set.of(), sbombleSpdx(directory, """
                {%s, "packages": []}""".formatted(SPDX_HEAD)));
    }
}
