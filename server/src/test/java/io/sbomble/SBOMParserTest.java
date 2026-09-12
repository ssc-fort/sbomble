/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.DomainModel;
import io.sbomble.model.Sbom;
import io.sbomble.sbom.SBOMParseException;
import io.sbomble.sbom.SbomFormat;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the SBOM parsing module: format detection, error handling, and importing several documents.
 *
 * @author jens dietrich
 */
public class SBOMParserTest {

    private final SBOMParser parser = new SBOMParser();

    @Test
    public void testDetectCycloneDXJson() {
        assertEquals(SbomFormat.CYCLONEDX_JSON,
                parser.detectFormat(TestResources.load(TestResources.FLASK_CYCLONEDX_JSON)));
    }

    @Test
    public void testDetectCycloneDXXml() {
        assertEquals(SbomFormat.CYCLONEDX_XML,
                parser.detectFormat(TestResources.load(TestResources.FLASK_CYCLONEDX_XML)));
    }

    @Test
    public void testDetectSpdxJson() {
        assertEquals(SbomFormat.SPDX_JSON,
                parser.detectFormat(TestResources.load(TestResources.FLASK_SPDX_JSON)));
    }

    @Test
    public void testDetectSpdxTagValue() {
        byte[] content = ("SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\n")
                .getBytes(StandardCharsets.UTF_8);
        assertEquals(SbomFormat.SPDX_TAG_VALUE, parser.detectFormat(content));
    }

    @Test
    public void testDetectUnknown() {
        assertEquals(SbomFormat.UNKNOWN, parser.detectFormat("hello world".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void testParseUnknownFormatFails() {
        DomainModel model = new DomainModel();
        assertThrows(SBOMParseException.class,
                () -> parser.parse("hello world".getBytes(StandardCharsets.UTF_8), "test.txt", model));
    }

    @Test
    public void testParseTagValueFails() {
        DomainModel model = new DomainModel();
        byte[] content = "SPDXVersion: SPDX-2.3\n".getBytes(StandardCharsets.UTF_8);
        assertThrows(SBOMParseException.class, () -> parser.parse(content, "test.spdx", model));
    }

    @Test
    public void testParseEmptyFails() {
        DomainModel model = new DomainModel();
        assertThrows(SBOMParseException.class, () -> parser.parse(new byte[0], "empty.json", model));
    }

    @Test
    public void testParseSpdx3Fails() {
        DomainModel model = new DomainModel();
        byte[] content = "{\"spdxVersion\":\"SPDX-3.0\"}".getBytes(StandardCharsets.UTF_8);
        assertThrows(SBOMParseException.class, () -> parser.parse(content, "test.spdx.json", model));
    }

    @Test
    public void testImportedSbomIsAddedToTheModel() throws Exception {
        DomainModel model = new DomainModel();
        Sbom sbom = parser.parse(TestResources.load(TestResources.DUPLICATES_CYCLONEDX_JSON),
                TestResources.DUPLICATES_CYCLONEDX_JSON, model);
        assertEquals("CycloneDX", sbom.getFormat());
        assertEquals("1.6", sbom.getSpecVersion());
        assertEquals("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", sbom.getId());
        assertNotNull(sbom.getRoot());
        assertEquals(sbom, model.getSbom());
    }

    /**
     * A domain model represents exactly one document. This is what keeps deduplication scoped to a
     * document: a duplicated component always means that this document lists a component more than once,
     * and never that two documents describe the same component.
     */
    @Test
    public void testASecondDocumentCannotBeImportedIntoTheSameModel() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        assertThrows(IllegalStateException.class,
                () -> parser.parse(TestResources.load(TestResources.FLASK_SPDX_JSON), "second.json", model));
    }

    /** Components of a document that is not the one under analysis do not affect the model. */
    @Test
    public void testEachDocumentHasItsOwnModel() throws Exception {
        DomainModel fromCycloneDX = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        DomainModel fromSpdx = TestResources.model(TestResources.FLASK_SPDX_JSON);
        // both documents describe flask, and in neither model is this a duplicated component
        assertEquals(1, fromCycloneDX.getComponent("pkg:pypi/flask@2.3.3").getDuplicateCount());
        assertEquals(1, fromSpdx.getComponent("pkg:pypi/flask@2.3.3").getDuplicateCount());
        assertEquals(0, fromCycloneDX.getDuplicatedComponents().size());
        assertEquals(0, fromSpdx.getDuplicatedComponents().size());
    }

    @Test
    public void testParseFromStream() throws Exception {
        DomainModel model = new DomainModel();
        Sbom sbom = parser.parse(new java.io.ByteArrayInputStream(
                TestResources.load(TestResources.FLASK_SPDX_JSON)), "stream", model);
        assertEquals("SPDX", sbom.getFormat());
        assertTrue(model.getComponents().size() > 0);
    }

    // ---------------------------------------------------------------- the checksum of the document

    /** Every document that is imported carries the SHA-256 of the bytes it was imported from. */
    @Test
    public void testTheSha256OfEveryDocumentIsRecorded() throws Exception {
        for (String name : TestResources.ALL) {
            byte[] content = TestResources.load(name);
            Sbom sbom = parser.parse(content, name, new DomainModel());
            assertEquals(sha256(content), sbom.getSha256(), "the checksum recorded for " + name);
            assertTrue(sbom.getSha256().matches("[0-9a-f]{64}"),
                    name + " has the checksum " + sbom.getSha256());
            // it is a property of the SBOM, and the view the hash API answers with
            assertEquals(sbom.getSha256(), sbom.getStringProperty(Sbom.SHA256));
            assertEquals(1, sbom.getHashes().size());
            assertEquals(sbom.getSha256(), sbom.getHashes().get(Sbom.SHA256));
        }
    }

    /** The checksum is of the document, so it does not depend on how the document was read. */
    @Test
    public void testTheSha256DoesNotDependOnHowTheDocumentWasRead() throws Exception {
        byte[] content = TestResources.load(TestResources.FLASK_SPDX_JSON);
        Sbom fromBytes = parser.parse(content, "flask.json", new DomainModel());
        Sbom fromStream = parser.parse(new java.io.ByteArrayInputStream(content), "upload",
                new DomainModel());
        assertEquals(sha256(content), fromBytes.getSha256());
        assertEquals(fromBytes.getSha256(), fromStream.getSha256());
    }

    /** Documents that describe the same program are still different files. */
    @Test
    public void testDifferentDocumentsHaveDifferentChecksums() throws Exception {
        Sbom json = parser.parse(TestResources.load(TestResources.FLASK_CYCLONEDX_JSON),
                TestResources.FLASK_CYCLONEDX_JSON, new DomainModel());
        Sbom xml = parser.parse(TestResources.load(TestResources.FLASK_CYCLONEDX_XML),
                TestResources.FLASK_CYCLONEDX_XML, new DomainModel());
        assertNotEquals(json.getSha256(), xml.getSha256());
    }

    /** The checksum expected for a document, computed independently of the parser. */
    private String sha256(byte[] content) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(content);
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) {
            hex.append(String.format("%02x", Integer.valueOf(b & 0xFF)));
        }
        return hex.toString();
    }
}
