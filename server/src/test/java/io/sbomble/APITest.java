/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests for the REST API. The server views one SBOM at a time, the tests that need a different document
 * import it, which replaces the one loaded in {@link #loadSbom()}.
 *
 * @author jens dietrich
 */
@SpringBootTest
@AutoConfigureMockMvc
public class APITest {

    private static final String DEMO = "pkg:maven/io.github.jensdietrich/duplicates-demo@1.0.0";
    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SbomService service;

    @BeforeEach
    public void loadSbom() throws Exception {
        service.clear();
        service.load(TestResources.load(TestResources.DUPLICATES_CYCLONEDX_JSON),
                TestResources.DUPLICATES_CYCLONEDX_JSON);
    }

    private void loadVulnerabilities() throws Exception {
        service.load(TestResources.load(TestResources.VULNERABILITIES_CYCLONEDX_JSON),
                TestResources.VULNERABILITIES_CYCLONEDX_JSON);
    }

    // ---------------------------------------------------------------- tree

    @Test
    public void testTree() throws Exception {
        mockMvc.perform(get("/tree"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value(DEMO))
               .andExpect(jsonPath("$.type").value("component"))
               .andExpect(jsonPath("$.name").value("duplicates-demo"))
               .andExpect(jsonPath("$.sbom.format").value("CycloneDX"))
               .andExpect(jsonPath("$.sbom.specVersion").value("1.6"))
               .andExpect(jsonPath("$.dependencies").isArray())
               .andExpect(jsonPath("$.dependencies.length()").value(3));
    }

    /** The duplicate occurs in the tree where the SBOM placed it, and reports its duplicate number. */
    @Test
    public void testTreeContainsDuplicatedComponent() throws Exception {
        mockMvc.perform(get("/tree"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.dependencies[1].dependencies[0].type").value("duplicated-component"))
               .andExpect(jsonPath("$.dependencies[1].dependencies[0].duplicateNumber").value(1))
               .andExpect(jsonPath("$.dependencies[1].dependencies[0].duplicateCount").value(2));
    }

    /**
     * The tree carries the properties of the document itself, not the properties by provider the details
     * endpoints return: it is a view of the whole graph, and asking every provider about every node of it
     * is not what this endpoint is for.
     */
    @Test
    public void testTreeWithProperties() throws Exception {
        mockMvc.perform(get("/tree").param("properties", "true"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.purl").value(DEMO))
               .andExpect(jsonPath("$.properties.sbom").doesNotExist());
    }

    @Test
    public void testTreeInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/tree"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.status").value(404))
               .andExpect(jsonPath("$.state").value("empty"));
    }

    // ---------------------------------------------------------------- mermaid

    @Test
    public void testMermaid() throws Exception {
        MvcResult result = mockMvc.perform(get("/mermaid"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        String mermaid = result.getResponse().getContentAsString();
        assertTrue(mermaid.startsWith("%%{init: {\"flowchart\":"), mermaid);
        assertTrue(mermaid.contains("flowchart LR"), mermaid);
        assertTrue(mermaid.contains("duplicates-demo@1.0.0"), mermaid);
        assertTrue(mermaid.contains("&lt;&lt;copy 2/2&gt;&gt;"), mermaid);
    }

    /** The error of a text/plain endpoint is still the JSON body every other endpoint uses. */
    /** The figure can be asked for without the test dependencies, which is what the client offers. */
    @Test
    public void testMermaidWithoutTheTestDependencies() throws Exception {
        service.load(TestResources.load(TestResources.DALEQ_CYCLONEDX_JSON),
                TestResources.DALEQ_CYCLONEDX_JSON);
        MvcResult with = mockMvc.perform(get("/mermaid")).andExpect(status().isOk()).andReturn();
        MvcResult without = mockMvc.perform(get("/mermaid").param("tests", "false"))
                                   .andExpect(status().isOk())
                                   .andReturn();
        String drawn = with.getResponse().getContentAsString();
        String shipped = without.getResponse().getContentAsString();
        assertTrue(drawn.contains("junit"), drawn);
        assertTrue(!shipped.contains("junit"), shipped);
        // and asking for them explicitly is the default
        MvcResult explicit = mockMvc.perform(get("/mermaid").param("tests", "true"))
                                    .andExpect(status().isOk())
                                    .andReturn();
        assertEquals(drawn, explicit.getResponse().getContentAsString());
    }

    /** The client needs to know whether there is anything to leave out before it offers to. */
    @Test
    public void testSbomReportsHowManyComponentsAreTestDependencies() throws Exception {
        mockMvc.perform(get("/sbom"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.testComponentCount").value(0));
        service.load(TestResources.load(TestResources.DALEQ_CYCLONEDX_JSON),
                TestResources.DALEQ_CYCLONEDX_JSON);
        mockMvc.perform(get("/sbom"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.testComponentCount").value(8));
    }

    @Test
    public void testMermaidInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/mermaid"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    // ---------------------------------------------------------------- metadata

    @Test
    public void testMetadata() throws Exception {
        mockMvc.perform(get("/metadata"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.format").value("CycloneDX"))
               .andExpect(jsonPath("$.formatVersion").value("1.6"))
               .andExpect(jsonPath("$.serialNumber").value("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"))
               .andExpect(jsonPath("$['metadata.timestamp']").value("2026-01-15T09:00:00Z"));
    }

    @Test
    public void testMetadataOfAnEnrichedSbom() throws Exception {
        service.load(TestResources.load(TestResources.DALEQ_CYCLONEDX_JSON),
                TestResources.DALEQ_CYCLONEDX_JSON);
        mockMvc.perform(get("/metadata"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$['metadata.tools.components.1.name']").value("cdxgen"))
               .andExpect(jsonPath("$['metadata.tools.components.2.name']").value("grype"));
    }

    @Test
    public void testMetadataOfAnSpdxDocument() throws Exception {
        service.load(TestResources.load(TestResources.FLASK_SPDX_JSON), TestResources.FLASK_SPDX_JSON);
        mockMvc.perform(get("/metadata"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.format").value("SPDX"))
               .andExpect(jsonPath("$.formatVersion").value("SPDX-2.3"))
               .andExpect(jsonPath("$['creationInfo.creators.1']").value("Tool: sbom4python-0.12.6"));
    }

    @Test
    public void testMetadataSummary() throws Exception {
        MvcResult result = mockMvc.perform(get("/metadatasummary"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        String summary = result.getResponse().getContentAsString();
        assertTrue(summary.startsWith("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/)"), summary);
        assertTrue(summary.contains("9:00:00"), summary);
        assertTrue(summary.endsWith("UTC, tools: none recorded"), summary);
        // no locale was given, so the summary is the one written for en-US
        MvcResult us = mockMvc.perform(get("/metadatasummary").param("locale", "en-US"))
                              .andExpect(status().isOk())
                              .andReturn();
        assertEquals(us.getResponse().getContentAsString(), summary);
    }

    /** The client passes its own locale, so the reader sees the time written the way they expect. */
    @Test
    public void testMetadataSummaryInTheLocaleOfTheClient() throws Exception {
        MvcResult result = mockMvc.perform(get("/metadatasummary").param("locale", "de-DE"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), "
                + "created 15.01.2026, 09:00:00 UTC, tools: none recorded",
                result.getResponse().getContentAsString());
    }

    @Test
    public void testMetadataSummaryWithAnUnusableLocale() throws Exception {
        MvcResult result = mockMvc.perform(get("/metadatasummary").param("locale", "Middle/Earth"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        MvcResult us = mockMvc.perform(get("/metadatasummary").param("locale", "en-US"))
                              .andExpect(status().isOk())
                              .andReturn();
        // an unusable locale is not an error, the summary falls back to en-US
        assertEquals(us.getResponse().getContentAsString(), result.getResponse().getContentAsString());
    }

    /** The document the client is most likely to load: three tools and a link to the specification. */
    @Test
    public void testMetadataSummaryNamesTheToolsAndTheSpecification() throws Exception {
        service.load(TestResources.load(TestResources.DALEQ_CYCLONEDX_JSON),
                TestResources.DALEQ_CYCLONEDX_JSON);
        MvcResult result = mockMvc.perform(get("/metadatasummary").param("locale", "de-DE"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), "
                + "created 24.08.2026, 20:27:58 UTC, "
                + "tools: [cdxgen 12.8.4](https://github.com/CycloneDX/cdxgen), "
                + "[grype 0.109.0](https://github.com/anchore/grype), "
                + "[parlay](https://github.com/snyk/parlay)",
                result.getResponse().getContentAsString());
    }

    @Test
    public void testMetadataSummaryOfAnSpdxDocument() throws Exception {
        service.load(TestResources.load(TestResources.DUPLICATES_SPDX_JSON),
                TestResources.DUPLICATES_SPDX_JSON);
        MvcResult result = mockMvc.perform(get("/metadatasummary").param("locale", "de-DE"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("[SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/), "
                + "created 15.01.2026, 09:00:00 UTC, tools: sbomble-testdata 1.0",
                result.getResponse().getContentAsString());
    }

    @Test
    public void testMetadataSummaryInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/metadatasummary"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    @Test
    public void testMetadataInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/metadata"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    // ---------------------------------------------------------------- the checksum of the document

    /** The hash API answers with the checksums of the document, as algorithm to value. */
    @Test
    public void testHash() throws Exception {
        mockMvc.perform(get("/hash"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.sha256")
                       .value(sha256(TestResources.load(TestResources.DUPLICATES_CYCLONEDX_JSON))));
    }

    /** It is the checksum of the document that is loaded, so it follows the document. */
    @Test
    public void testHashFollowsTheDocumentThatIsLoaded() throws Exception {
        MvcResult before = mockMvc.perform(get("/hash")).andExpect(status().isOk()).andReturn();
        loadVulnerabilities();
        MvcResult after = mockMvc.perform(get("/hash"))
                                 .andExpect(status().isOk())
                                 .andExpect(jsonPath("$.sha256").value(
                                         sha256(TestResources.load(
                                                 TestResources.VULNERABILITIES_CYCLONEDX_JSON))))
                                 .andReturn();
        assertTrue(!before.getResponse().getContentAsString()
                          .equals(after.getResponse().getContentAsString()),
                "the checksum did not change with the document");
    }

    /** An uploaded document is hashed as it arrives, so the upload can be quoted exactly. */
    @Test
    public void testHashOfAnUploadedDocument() throws Exception {
        byte[] content = TestResources.load(TestResources.FLASK_SPDX_JSON);
        mockMvc.perform(multipart("/sbom").file(new MockMultipartFile("file", "flask.spdx.json",
                        MediaType.APPLICATION_JSON_VALUE, content)))
               .andExpect(status().isCreated());
        mockMvc.perform(get("/hash"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.sha256").value(sha256(content)));
    }

    @Test
    public void testHashInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/hash"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    /** The checksum expected for a document, computed independently of the server. */
    private String sha256(byte[] content) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(content);
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) {
            hex.append(String.format("%02x", Integer.valueOf(b & 0xFF)));
        }
        return hex.toString();
    }

    // ---------------------------------------------------------------- components

    /**
     * A node is served as what it is and what the providers answered about it. What the component is
     * called, what it is under and what it depends on are the answer of the provider "sbom", which reads
     * the document, and are not fields of the response.
     */
    @Test
    public void testComponentDetails() throws Exception {
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value(COMMONS_LANG3))
               .andExpect(jsonPath("$.type").value("component"))
               .andExpect(jsonPath("$.properties.sbom.name").value("commons-lang3"))
               .andExpect(jsonPath("$.properties.sbom.version").value("3.12.0"))
               .andExpect(jsonPath("$.properties.sbom['bom-ref']").value("lib-a"))
               .andExpect(jsonPath("$.properties.sbom.licenses[0].id").value("Apache-2.0"))
               // how often the document lists the component, the duplicates are not listed themselves
               .andExpect(jsonPath("$.properties.sbom.duplicateCount").value(2))
               .andExpect(jsonPath("$.properties.sbom.duplicates").doesNotExist())
               // nothing of the node itself is served beside the id and the kind any more
               .andExpect(jsonPath("$.name").doesNotExist())
               .andExpect(jsonPath("$.licenses").doesNotExist());
    }

    /**
     * The other direction of the dependency relationship is not answered: a document says which
     * components a component depends on, and who depends on it is something sbomble works out.
     */
    @Test
    public void testDependentsAreNotServed() throws Exception {
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.dependents").doesNotExist())
               .andExpect(jsonPath("$.properties.sbom.dependents").doesNotExist())
               .andExpect(jsonPath("$.properties.sbom.dependencies").isArray());
    }

    /**
     * A component whose id sbomble had to generate is served like any other. That the id is one of ours
     * is not answered: it says something about the id, not about the component.
     */
    @Test
    public void testComponentWithAPseudoId() throws Exception {
        mockMvc.perform(get("/components/{id}", "pseudoid:component:legacy-utils@0.9"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value("pseudoid:component:legacy-utils@0.9"))
               .andExpect(jsonPath("$.properties.sbom.name").value("legacy-utils"))
               .andExpect(jsonPath("$.pseudoId").doesNotExist())
               .andExpect(jsonPath("$.properties.sbom.pseudoId").doesNotExist());
    }

    @Test
    public void testUnknownComponentIsNotFound() throws Exception {
        mockMvc.perform(get("/components/{id}", "pkg:maven/org.does.not/exist@1.0"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.status").value(404))
               .andExpect(jsonPath("$.kind").value("component"));
    }

    @Test
    public void testListComponents() throws Exception {
        mockMvc.perform(get("/components"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(4))
               .andExpect(jsonPath("$.components").isArray());
    }

    @Test
    public void testListComponentsWithQuery() throws Exception {
        mockMvc.perform(get("/components").param("q", "commons-lang3"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(1))
               .andExpect(jsonPath("$.components[0].id").value(COMMONS_LANG3));
    }

    // ---------------------------------------------------------------- vulnerabilities

    @Test
    public void testVulnerabilityDetails() throws Exception {
        loadVulnerabilities();
        mockMvc.perform(get("/vulnerabilities/{id}", "CVE-2021-44228"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value("CVE-2021-44228"))
               .andExpect(jsonPath("$.type").value("vulnerability"))
               .andExpect(jsonPath("$.properties.sbom.affectedComponents[0].id").value(LOG4J))
               .andExpect(jsonPath("$.properties.sbom.ratings[0].severity").value("critical"));
    }

    @Test
    public void testUnknownVulnerabilityIsNotFound() throws Exception {
        mockMvc.perform(get("/vulnerabilities/{id}", "CVE-1999-0001"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("vulnerability"));
    }

    @Test
    public void testListVulnerabilities() throws Exception {
        loadVulnerabilities();
        mockMvc.perform(get("/vulnerabilities"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(2));
    }

    // ---------------------------------------------------------------- licenses

    @Test
    public void testLicenseDetails() throws Exception {
        mockMvc.perform(get("/licenses/{id}", "Apache-2.0"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value("Apache-2.0"))
               .andExpect(jsonPath("$.type").value("license"))
               .andExpect(jsonPath("$.properties.sbom.components").isArray());
    }

    /**
     * The id of a license is a short name sbomble looks up, not a name the document gave it, so it is not
     * answered as one. A license the document does name keeps that name.
     */
    @Test
    public void testLicenseNameIsOnlyTheDocumentsName() throws Exception {
        mockMvc.perform(get("/licenses/{id}", "Apache-2.0"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.sbom.spdxId").doesNotExist())
               .andExpect(jsonPath("$.properties.sbom.name").doesNotExist());
    }

    @Test
    public void testUnknownLicenseIsNotFound() throws Exception {
        mockMvc.perform(get("/licenses/{id}", "No-Such-License-1.0"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("license"));
    }

    @Test
    public void testListLicenses() throws Exception {
        mockMvc.perform(get("/licenses"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(2));
    }

    // ---------------------------------------------------------------- the document itself

    /**
     * The document is served as it arrived: byte for byte, so that what the checksums identify is what a
     * reader gets, and as the format it is.
     */
    @Test
    public void testRawDocument() throws Exception {
        byte[] document = TestResources.load(TestResources.DUPLICATES_CYCLONEDX_JSON);
        MvcResult result = mockMvc.perform(get("/raw"))
               .andExpect(status().isOk())
               .andExpect(content().contentType(MediaType.APPLICATION_JSON))
               .andReturn();
        assertArrayEquals(document, result.getResponse().getContentAsByteArray());
    }

    /** An XML document is served as XML, and is not turned into the JSON the parser works on. */
    @Test
    public void testRawDocumentOfAnXmlSbom() throws Exception {
        byte[] document = TestResources.load(TestResources.FLASK_CYCLONEDX_XML);
        service.load(document, TestResources.FLASK_CYCLONEDX_XML);
        MvcResult result = mockMvc.perform(get("/raw"))
               .andExpect(status().isOk())
               .andExpect(content().contentType(MediaType.APPLICATION_XML))
               .andReturn();
        assertArrayEquals(document, result.getResponse().getContentAsByteArray());
    }

    /** The document is offered under the name it arrived with, so that saving it keeps that name. */
    @Test
    public void testRawDocumentIsNamed() throws Exception {
        mockMvc.perform(get("/raw"))
               .andExpect(status().isOk())
               .andExpect(header().string("Content-Disposition",
                       "inline; filename=\"" + TestResources.DUPLICATES_CYCLONEDX_JSON + "\""));
    }

    /** Importing a document replaces the one that is served, as it replaces everything else. */
    @Test
    public void testRawDocumentFollowsTheImport() throws Exception {
        byte[] imported = TestResources.load(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        mockMvc.perform(multipart("/sbom").file(new MockMultipartFile("file",
                        TestResources.VULNERABILITIES_CYCLONEDX_JSON, "application/json", imported)))
               .andExpect(status().isCreated());
        MvcResult result = mockMvc.perform(get("/raw")).andExpect(status().isOk()).andReturn();
        assertArrayEquals(imported, result.getResponse().getContentAsByteArray());
    }

    @Test
    public void testRawDocumentInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/raw"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    // ---------------------------------------------------------------- the source view

    /**
     * The source view is the same document as a page that can be read: every line of the file, numbered,
     * and nothing reformatted -- the line numbers a node records are the line numbers of that file.
     */
    @Test
    public void testSource() throws Exception {
        MvcResult result = mockMvc.perform(get("/source"))
               .andExpect(status().isOk())
               .andReturn();
        assertTrue(result.getResponse().getContentType().startsWith("text/html"),
                result.getResponse().getContentType());
        String page = result.getResponse().getContentAsString();
        assertTrue(page.startsWith("<!doctype html>"), page.substring(0, 40));
        // duplicates-cyclonedx-1.6.json has 63 lines, all of them are there and there is no line 64
        assertTrue(page.contains("id=\"L63\""), "the last line is missing");
        assertFalse(page.contains("id=\"L64\""), "there is a line that is not in the document");
        assertTrue(page.contains("duplicates-demo"), "the document itself is not shown");
        assertTrue(page.contains(TestResources.DUPLICATES_CYCLONEDX_JSON), "the document is not named");
    }

    /** The lines that are asked for are marked, and the page scrolls to the first of them. */
    @Test
    public void testSourceMarksTheLinesItIsGiven() throws Exception {
        String page = mockMvc.perform(get("/source").param("lines", "19-28"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        assertTrue(page.contains("<tr class=\"hl start\" id=\"L19\""), "line 19 is not the first marked");
        assertTrue(page.contains("<tr class=\"hl\" id=\"L28\""), "line 28 is not marked");
        assertTrue(page.contains("<tr id=\"L18\""), "line 18 is marked and should not be");
    }

    /**
     * Several ranges, which is what a component the document lists twice points at: the entry of the
     * component and the entry of its duplicate.
     */
    @Test
    public void testSourceMarksSeveralRanges() throws Exception {
        String page = mockMvc.perform(get("/source").param("lines", "19-28,38-47"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        assertTrue(page.contains("<tr class=\"hl start\" id=\"L19\""), "the first entry is not marked");
        assertTrue(page.contains("<tr class=\"hl\" id=\"L38\""), "the second entry is not marked");
        assertTrue(page.contains("<tr id=\"L33\""), "a line between the entries is marked");
    }

    /** A parameter that names no lines is ignored: the document is shown with nothing marked. */
    @Test
    public void testSourceWithoutUsableLines() throws Exception {
        String page = mockMvc.perform(get("/source").param("lines", "nonsense"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        assertFalse(page.contains("class=\"hl"), "something is marked");
    }

    /** The lines a node records address the source view, which is what the menu of the client does. */
    @Test
    public void testSourceMarksWhatANodeRecords() throws Exception {
        MvcResult details = mockMvc.perform(get("/components/" + COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.location.firstLine").value(19))
               .andExpect(jsonPath("$.location.lastLine").value(28))
               .andExpect(jsonPath("$.locations[1].firstLine").value(38))
               .andReturn();
        assertTrue(details.getResponse().getContentAsString().contains("\"lastLine\":47"));
        String page = mockMvc.perform(get("/source").param("lines", "19-28,38-47"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        assertTrue(page.contains("lib-a-again"), "the second entry is not in the view");
    }

    /** An XML document is shown as XML, the way it arrived. */
    @Test
    public void testSourceOfAnXmlSbom() throws Exception {
        service.load(TestResources.load(TestResources.FLASK_CYCLONEDX_XML),
                TestResources.FLASK_CYCLONEDX_XML);
        String page = mockMvc.perform(get("/source"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        assertTrue(page.contains("&lt;bom"), "the XML document is not shown as it is");
    }

    @Test
    public void testSourceInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/source"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    // ---------------------------------------------------------------- where a node was defined

    /**
     * A node says where in the document it was defined, beside its id and its type. This is not what the
     * document says, it is where the document says it, so it is not an answer of a data provider.
     */
    @Test
    public void testANodeIsLocated() throws Exception {
        mockMvc.perform(get("/components/" + DEMO))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.location.firstLine").value(8))
               .andExpect(jsonPath("$.location.lastLine").value(16))
               // one entry, so there is no list of them
               .andExpect(jsonPath("$.locations").doesNotExist());
    }

    /**
     * A component the document lists twice is located by every entry the document has for it: the entries
     * are what tells the occurrences apart, and they are what the source view marks.
     */
    @Test
    public void testAComponentIsLocatedByEveryEntry() throws Exception {
        mockMvc.perform(get("/components/" + COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.locations.length()").value(2))
               .andExpect(jsonPath("$.locations[0].firstLine").value(19))
               .andExpect(jsonPath("$.locations[0].lastLine").value(28))
               .andExpect(jsonPath("$.locations[1].firstLine").value(38))
               .andExpect(jsonPath("$.locations[1].lastLine").value(47));
    }

    /** A license is one node however many components declare it, and it records each declaration. */
    @Test
    public void testALicenseIsLocatedByEveryDeclaration() throws Exception {
        mockMvc.perform(get("/licenses/Apache-2.0"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.location.firstLine").value(15))
               .andExpect(jsonPath("$.locations.length()").value(4));
    }

    /** The figure carries the lines of every node that has them, so the menu does not have to ask. */
    @Test
    public void testTheFigureCarriesTheLines() throws Exception {
        String figure = mockMvc.perform(get("/mermaid"))
               .andExpect(status().isOk())
               .andReturn().getResponse().getContentAsString();
        // every copy of a component points at every entry the document has for it
        assertTrue(figure.contains("data-loc='19-28,38-47'"), figure);
        // and a license drawn under a component points at where that component declares it
        assertTrue(figure.contains("data-loc='36'"), figure);
    }

    // ---------------------------------------------------------------- data providers

    /**
     * The properties of a node come from the data providers and are keyed by the id of the provider. The
     * providers sbomble ships with all report the id "sbom" and answer from the document, so what they
     * contribute is what the API used to return flat.
     */
    @Test
    public void testComponentPropertiesAreByProvider() throws Exception {
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.sbom").exists())
               .andExpect(jsonPath("$.properties.sbom.name").value("commons-lang3"))
               // the properties are not also there flat, the layer replaced them
               .andExpect(jsonPath("$.properties.name").doesNotExist());
    }

    /**
     * A response is the node and the answers about it, nothing else: what the node is -- its id, its type
     * and where the document defines it -- and the properties the providers answered.
     *
     * <p>Where a node is defined is part of what it is rather than an answer: a line number is not
     * something the document says, it is where the document says it. <code>locations</code> is only there
     * when the document defines the node in more than one place.</p>
     */
    @Test
    public void testAResponseIsOnlyTheNodeAndTheAnswers() throws Exception {
        // a component the document lists once: one place, so there is no list of them
        mockMvc.perform(get("/components/{id}", DEMO))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.length()").value(4))
               .andExpect(jsonPath("$.id").exists())
               .andExpect(jsonPath("$.type").exists())
               .andExpect(jsonPath("$.location").exists())
               .andExpect(jsonPath("$.locations").doesNotExist())
               .andExpect(jsonPath("$.properties").exists());
        // one the document lists twice: both entries are reported, and nothing else is added
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.length()").value(5))
               .andExpect(jsonPath("$.id").exists())
               .andExpect(jsonPath("$.type").exists())
               .andExpect(jsonPath("$.location").exists())
               .andExpect(jsonPath("$.locations").isArray())
               .andExpect(jsonPath("$.properties").exists());
        // and a license several components declare, which records each declaration
        mockMvc.perform(get("/licenses/{id}", "Apache-2.0"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.length()").value(5))
               .andExpect(jsonPath("$.id").exists())
               .andExpect(jsonPath("$.type").exists())
               .andExpect(jsonPath("$.location").exists())
               .andExpect(jsonPath("$.locations").isArray())
               .andExpect(jsonPath("$.properties").exists());
    }

    @Test
    public void testLicensePropertiesAreByProvider() throws Exception {
        mockMvc.perform(get("/licenses/{id}", "Apache-2.0"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.sbom.components").isArray());
    }

    @Test
    public void testVulnerabilityPropertiesAreByProvider() throws Exception {
        loadVulnerabilities();
        mockMvc.perform(get("/vulnerabilities/{id}", "CVE-2021-44228"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.sbom.id").value("CVE-2021-44228"));
    }

    /**
     * A provider is asked about the node the request is about, so a component that is in the document
     * gets the properties of that component and not of another one.
     */
    @Test
    public void testEachNodeGetsItsOwnProperties() throws Exception {
        mockMvc.perform(get("/components/{id}", DEMO))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.properties.sbom.purl").value(DEMO));
    }

    /** The services API describes the providers that are loaded, so that a client can name their blocks. */
    @Test
    public void testServices() throws Exception {
        mockMvc.perform(get("/services"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.sbom.name").value("SBOM"))
               .andExpect(jsonPath("$.sbom.about").isString())
               // the three classes of io.sbomble.spi.sbom share an id and are one provider to a client
               .andExpect(jsonPath("$.sbom.kinds").isArray())
               .andExpect(jsonPath("$.sbom.kinds.length()").value(3));
    }

    /** Which providers are loaded does not depend on a document, so this is answered while empty. */
    @Test
    public void testServicesInTheEmptyState() throws Exception {
        service.clear();
        mockMvc.perform(get("/services"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.sbom.name").value("SBOM"));
    }

    // ---------------------------------------------------------------- analyses

    /** The analyses that are loaded, with the version each reports. */
    @Test
    public void testAnalyses() throws Exception {
        mockMvc.perform(get("/analyses"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$").isArray())
               .andExpect(jsonPath("$[?(@.id == 'test-analysis')].version").value("2.1.0"))
               .andExpect(jsonPath("$[?(@.id == 'test-analysis')].name").value("Test Analysis"))
               .andExpect(jsonPath("$[?(@.id == 'test-analysis')].about").isNotEmpty());
    }

    /** Which analyses are loaded does not depend on a document, so this is answered while empty. */
    @Test
    public void testAnalysesInTheEmptyState() throws Exception {
        service.clear();
        mockMvc.perform(get("/analyses"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$[?(@.id == 'test-analysis')].version").value("2.1.0"));
    }

    /** The form of an analysis is the schema it states, and is answered while empty as well. */
    @Test
    public void testAnalysisForm() throws Exception {
        service.clear();
        mockMvc.perform(get("/analysis/test-analysis/form"))
               .andExpect(status().isOk())
               .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
               .andExpect(jsonPath("$.type").value("object"))
               .andExpect(jsonPath("$.properties.depth.type").value("number"));
    }

    /** The report is markdown, rendered from the findings, and names the SBOM that is loaded. */
    @Test
    public void testAnalysisReport() throws Exception {
        MvcResult result = mockMvc.perform(get("/analysis/test-analysis/md"))
                                  .andExpect(status().isOk())
                                  .andExpect(content().contentTypeCompatibleWith("text/markdown"))
                                  .andReturn();
        String report = result.getResponse().getContentAsString();
        assertTrue(report.startsWith("0 options\n"), report);
        assertTrue(report.contains("## document"), report);
        assertTrue(report.contains("| `INFO` | " + TestResources.DUPLICATES_CYCLONEDX_JSON + " |"),
                report);
    }

    /** The form a request states reaches the analysis, with the types the json states. */
    @Test
    public void testAnalysisReportWithAForm() throws Exception {
        MvcResult result = mockMvc.perform(get("/analysis/test-analysis/md")
                                           .param("form", "{\"depth\":3,\"deep\":true,\"of\":[\"a\"]}"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        String report = result.getResponse().getContentAsString();
        assertTrue(report.contains("| depth | 3 |"), report);
        assertTrue(report.contains("| deep | true |"), report);
        assertTrue(report.contains("| of | [a] |"), "a value can be a list: " + report);
    }

    /** The json API returns the findings, with the analysis, the document and the form it ran with. */
    @Test
    public void testAnalysisResult() throws Exception {
        mockMvc.perform(get("/analysis/test-analysis/json").param("form", "{\"depth\":3}"))
               .andExpect(status().isOk())
               .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
               .andExpect(jsonPath("$.analysis.id").value("test-analysis"))
               .andExpect(jsonPath("$.analysis.version").value("2.1.0"))
               .andExpect(jsonPath("$.sbom.source").value(TestResources.DUPLICATES_CYCLONEDX_JSON))
               .andExpect(jsonPath("$.sbom.hash.sha256").exists())
               .andExpect(jsonPath("$.form.depth").value(3))
               .andExpect(jsonPath("$.summary").value("1 options"))
               .andExpect(jsonPath("$.findings[0].kind").value("document"))
               .andExpect(jsonPath("$.findings[0].severity").value("INFO"))
               .andExpect(jsonPath("$.findings[0].nodes").isArray())
               .andExpect(jsonPath("$.findings[0].nodes", hasSize(0)))
               .andExpect(jsonPath("$.findings[1].kind").value("option"))
               .andExpect(jsonPath("$.findings[1].description").value("depth"))
               .andExpect(jsonPath("$.findings[1].values.value").value("3"));
    }

    /** Every field of a finding is written, so a null severity is a key with no value. */
    @Test
    public void testAFindingCarriesEveryField() throws Exception {
        mockMvc.perform(get("/analysis/test-analysis/json").param("form", "{\"depth\":3}"))
               .andExpect(status().isOk())
               // a key whose value is null is a key JsonPath reads as absent, so the map is asked
               .andExpect(jsonPath("$.findings[1]", hasKey("severity")))
               .andExpect(jsonPath("$.findings[1].severity").value(nullValue()))
               .andExpect(jsonPath("$.findings[1].context").isArray())
               .andExpect(jsonPath("$.findings[1].nodes").isArray());
    }

    /** An analysis that is not loaded is a 404, like any other id the server does not know. */
    @Test
    public void testAnAnalysisThatDoesNotExist() throws Exception {
        mockMvc.perform(get("/analysis/absent/md"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("analysis"))
               .andExpect(jsonPath("$.id").value("absent"));
        mockMvc.perform(get("/analysis/absent/json"))
               .andExpect(status().isNotFound());
        mockMvc.perform(get("/analysis/absent/form"))
               .andExpect(status().isNotFound());
    }

    /** There is nothing to analyse while no document is loaded, whichever format is asked for. */
    @Test
    public void testAnAnalysisInTheEmptyState() throws Exception {
        service.clear();
        mockMvc.perform(get("/analysis/test-analysis/md"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
        mockMvc.perform(get("/analysis/test-analysis/json"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    /** A form that is not json, and one that is json but not an object, are both the request's fault. */
    @Test
    public void testAFormThatIsNotAJsonObject() throws Exception {
        mockMvc.perform(get("/analysis/test-analysis/md").param("form", "depth=3"))
               .andExpect(status().isBadRequest())
               .andExpect(jsonPath("$.status").value(400));
        mockMvc.perform(get("/analysis/test-analysis/md").param("form", "[1,2]"))
               .andExpect(status().isBadRequest())
               .andExpect(jsonPath("$.error").value(org.hamcrest.Matchers.containsString("json object")));
        mockMvc.perform(get("/analysis/test-analysis/json").param("form", "depth=3"))
               .andExpect(status().isBadRequest());
    }

    /** An empty form parameter is no form, not a bad one: the analysis is asked with no options. */
    @Test
    public void testAnEmptyForm() throws Exception {
        mockMvc.perform(get("/analysis/test-analysis/json").param("form", ""))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.form").isEmpty())
               .andExpect(jsonPath("$.findings", hasSize(1)));
    }

    // ---------------------------------------------------------------- links

    @Test
    public void testComponentLink() throws Exception {
        MvcResult result = mockMvc.perform(get("/componentlink/{id}", COMMONS_LANG3))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("https://central.sonatype.com/artifact/org.apache.commons/commons-lang3/3.12.0",
                result.getResponse().getContentAsString());
    }

    @Test
    public void testComponentLinkOfAPackageOfAnotherRepository() throws Exception {
        loadVulnerabilities();
        MvcResult result = mockMvc.perform(get("/componentlink/{id}", "pkg:npm/lodash@4.17.15"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("https://www.npmjs.com/package/lodash/v/4.17.15",
                result.getResponse().getContentAsString());
    }

    /** A component sbomble cannot address has no link, which is not an error of the request. */
    @Test
    public void testComponentWithoutALinkIsNotFound() throws Exception {
        mockMvc.perform(get("/componentlink/{id}", "pkg:golang/github.com/gorilla/mux@1.8.0"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("component link"));
        mockMvc.perform(get("/componentlink/{id}", "pseudoid:component:legacy-utils@0.9"))
               .andExpect(status().isNotFound());
    }

    @Test
    public void testVulnerabilityLink() throws Exception {
        loadVulnerabilities();
        MvcResult result = mockMvc.perform(get("/vulnerabilitylink/{id}", "CVE-2021-44228"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                result.getResponse().getContentAsString());
        MvcResult advisory = mockMvc.perform(get("/vulnerabilitylink/{id}", "GHSA-p6mc-m468-83gg"))
                                    .andExpect(status().isOk())
                                    .andReturn();
        assertEquals("https://github.com/advisories/GHSA-p6mc-m468-83gg",
                advisory.getResponse().getContentAsString());
    }

    @Test
    public void testVulnerabilityWithoutALinkIsNotFound() throws Exception {
        mockMvc.perform(get("/vulnerabilitylink/{id}", "PYSEC-2021-137"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("vulnerability link"));
    }

    @Test
    public void testLicenseLink() throws Exception {
        MvcResult result = mockMvc.perform(get("/licenselink/{id}", "Apache-2.0"))
                                  .andExpect(status().isOk())
                                  .andReturn();
        assertEquals("https://www.apache.org/licenses/LICENSE-2.0",
                result.getResponse().getContentAsString());
    }

    @Test
    public void testUnknownLicenseHasNoLink() throws Exception {
        mockMvc.perform(get("/licenselink/{id}", "Weird-Corp-1.0"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("license link"));
    }

    /**
     * The link endpoints answer from the id alone, so they work while the server holds no SBOM -- unlike
     * every other endpoint that addresses a node.
     */
    @Test
    public void testLinksAreAnsweredInTheEmptyState() throws Exception {
        service.clear();
        MvcResult license = mockMvc.perform(get("/licenselink/{id}", "MIT"))
                                   .andExpect(status().isOk())
                                   .andReturn();
        assertEquals("https://opensource.org/license/mit", license.getResponse().getContentAsString());
        MvcResult component = mockMvc.perform(get("/componentlink/{id}", "pkg:pypi/flask@2.3.3"))
                                     .andExpect(status().isOk())
                                     .andReturn();
        assertEquals("https://pypi.org/project/flask/2.3.3/",
                component.getResponse().getContentAsString());
        MvcResult vulnerability = mockMvc.perform(get("/vulnerabilitylink/{id}", "CVE-2021-44228"))
                                         .andExpect(status().isOk())
                                         .andReturn();
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                vulnerability.getResponse().getContentAsString());
    }

    // ---------------------------------------------------------------- the SBOM

    @Test
    public void testSbomMetadata() throws Exception {
        mockMvc.perform(get("/sbom"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"))
               .andExpect(jsonPath("$.format").value("CycloneDX"))
               .andExpect(jsonPath("$.root.id").value(DEMO));
    }

    @Test
    public void testSbomMetadataInTheEmptyStateIsNotFound() throws Exception {
        service.clear();
        mockMvc.perform(get("/sbom"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    /**
     * In the empty state every endpoint is well defined: those that need an SBOM answer 404 with
     * "state": "empty", the listings answer 200 with nothing in them.
     */
    @Test
    public void testTheEmptyState() throws Exception {
        service.clear();
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.kind").value("component"));
        mockMvc.perform(get("/components"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(0))
               .andExpect(jsonPath("$.components.length()").value(0));
        mockMvc.perform(get("/vulnerabilities"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(0));
        mockMvc.perform(get("/licenses"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(0));
        // deleting in the empty state is not an error, the server stays empty
        mockMvc.perform(delete("/sbom")).andExpect(status().isNoContent());
        mockMvc.perform(get("/sbom")).andExpect(status().isNotFound());
    }

    /** From the empty state, importing a document moves the server to the loaded state. */
    @Test
    public void testImportFromTheEmptyState() throws Exception {
        service.clear();
        MockMultipartFile file = new MockMultipartFile("file", TestResources.FLASK_SPDX_JSON,
                MediaType.APPLICATION_JSON_VALUE, TestResources.load(TestResources.FLASK_SPDX_JSON));
        mockMvc.perform(multipart("/sbom").file(file))
               .andExpect(status().isCreated())
               .andExpect(jsonPath("$.imported.format").value("SPDX"));
        mockMvc.perform(get("/sbom")).andExpect(status().isOk());
        mockMvc.perform(get("/tree"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.id").value("pkg:pypi/flask@2.3.3"));
    }

    /** An import that fails in the empty state leaves the server empty. */
    @Test
    public void testFailedImportInTheEmptyState() throws Exception {
        service.clear();
        MockMultipartFile file = new MockMultipartFile("file", "invalid.json",
                MediaType.APPLICATION_JSON_VALUE, "this is not an SBOM".getBytes("UTF-8"));
        mockMvc.perform(multipart("/sbom").file(file)).andExpect(status().isBadRequest());
        mockMvc.perform(get("/sbom"))
               .andExpect(status().isNotFound())
               .andExpect(jsonPath("$.state").value("empty"));
    }

    /** Importing an SBOM replaces the one that was loaded before. */
    @Test
    public void testImportReplacesTheLoadedSbom() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", TestResources.FLASK_SPDX_JSON,
                MediaType.APPLICATION_JSON_VALUE, TestResources.load(TestResources.FLASK_SPDX_JSON));
        mockMvc.perform(multipart("/sbom").file(file))
               .andExpect(status().isCreated())
               .andExpect(jsonPath("$.imported.format").value("SPDX"))
               .andExpect(jsonPath("$.imported.componentCount").value(7));
        mockMvc.perform(get("/components/{id}", "pkg:pypi/flask@2.3.3"))
               .andExpect(status().isOk());
        // the components of the document that was loaded before are gone
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3))
               .andExpect(status().isNotFound());
    }

    @Test
    public void testImportOfSeveralDocumentsFails() throws Exception {
        MockMultipartFile first = new MockMultipartFile("file", TestResources.FLASK_SPDX_JSON,
                MediaType.APPLICATION_JSON_VALUE, TestResources.load(TestResources.FLASK_SPDX_JSON));
        MockMultipartFile second = new MockMultipartFile("file", TestResources.FLASK_CYCLONEDX_JSON,
                MediaType.APPLICATION_JSON_VALUE, TestResources.load(TestResources.FLASK_CYCLONEDX_JSON));
        mockMvc.perform(multipart("/sbom").file(first).file(second))
               .andExpect(status().isBadRequest())
               .andExpect(jsonPath("$.status").value(400));
        // the SBOM that was loaded before is untouched
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3)).andExpect(status().isOk());
    }

    @Test
    public void testImportOfAnInvalidSbomFails() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "invalid.json",
                MediaType.APPLICATION_JSON_VALUE, "this is not an SBOM".getBytes("UTF-8"));
        mockMvc.perform(multipart("/sbom").file(file))
               .andExpect(status().isBadRequest())
               .andExpect(jsonPath("$.status").value(400));
        // a document that cannot be parsed does not replace the SBOM that is loaded
        mockMvc.perform(get("/components/{id}", COMMONS_LANG3)).andExpect(status().isOk());
    }

    @Test
    public void testDeleteSbom() throws Exception {
        mockMvc.perform(delete("/sbom")).andExpect(status().isNoContent());
        mockMvc.perform(get("/sbom")).andExpect(status().isNotFound());
        mockMvc.perform(get("/tree")).andExpect(status().isNotFound());
        mockMvc.perform(get("/components"))
               .andExpect(status().isOk())
               .andExpect(jsonPath("$.total").value(0));
    }
}
