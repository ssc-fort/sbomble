/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.DomainModel;
import io.sbomble.model.Metadata;
import io.sbomble.model.Sbom;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the metadata of an SBOM: what is extracted, and how it is flattened for display.
 *
 * @author jens dietrich
 */
public class MetadataTest {

    private static final Locale US = Locale.forLanguageTag("en-US");
    /**
     * The tools of the daleq document: cdxgen produced it, grype and parlay enriched it. A tool sbomble
     * knows is written as a link to its home page, so that a client can show the name as the link.
     */
    private static final String DALEQ_TOOLS = "[cdxgen 12.8.4](https://github.com/CycloneDX/cdxgen), "
            + "[grype 0.109.0](https://github.com/anchore/grype), "
            + "[parlay](https://github.com/snyk/parlay)";
    private static final Locale GERMANY = Locale.forLanguageTag("de-DE");

    private Map<String,Object> metadataOf(String resource) throws Exception {
        DomainModel model = TestResources.model(resource);
        return model.getSbom().getMetadata().flatten();
    }

    private String summaryOf(String resource, Locale locale) throws Exception {
        return TestResources.model(resource).getSbom().getMetadataSummary(locale);
    }

    /** An SBOM with metadata that was not read from a document, for the cases the fixtures do not cover. */
    private Sbom sbom(String format, String version) {
        return new Sbom("urn:uuid:test", format, version, "test.json");
    }

    // ---------------------------------------------------------------- flattening

    @Test
    public void testTheFormatComesFirst() {
        Metadata metadata = new Metadata("CycloneDX", "1.6");
        metadata.set("serialNumber", "urn:uuid:1");
        assertEquals(Arrays.asList("format", "formatVersion", "serialNumber"),
                new ArrayList<>(metadata.flatten().keySet()));
        assertEquals("CycloneDX", metadata.flatten().get("format"));
        assertEquals("1.6", metadata.flatten().get("formatVersion"));
    }

    @Test
    public void testNestedObjectsBecomeDottedKeys() {
        Metadata metadata = new Metadata("CycloneDX", "1.6");
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("timestamp", "2026-01-15T09:00:00Z");
        Map<String,Object> deeper = new LinkedHashMap<>();
        deeper.put("name", "cdxgen");
        inner.put("tool", deeper);
        metadata.set("metadata", inner);

        Map<String,Object> flat = metadata.flatten();
        assertEquals("2026-01-15T09:00:00Z", flat.get("metadata.timestamp"));
        assertEquals("cdxgen", flat.get("metadata.tool.name"));
    }

    /** The elements of an array are numbered from 1. */
    @Test
    public void testArrayElementsAreNumberedFromOne() {
        Metadata metadata = new Metadata("CycloneDX", "1.6");
        Map<String,Object> first = new LinkedHashMap<>();
        first.put("bom-ref", "pkg:npm/cdxgen@12.8.4");
        Map<String,Object> second = new LinkedHashMap<>();
        second.put("bom-ref", "pkg:npm/grype@0.109.0");
        Map<String,Object> components = new LinkedHashMap<>();
        components.put("components", Arrays.asList(first, second));
        Map<String,Object> outer = new LinkedHashMap<>();
        outer.put("tools", components);
        metadata.set("metadata", outer);

        Map<String,Object> flat = metadata.flatten();
        assertEquals("pkg:npm/cdxgen@12.8.4", flat.get("metadata.tools.components.1.bom-ref"));
        assertEquals("pkg:npm/grype@0.109.0", flat.get("metadata.tools.components.2.bom-ref"));
        assertNull(flat.get("metadata.tools.components.0.bom-ref"));
    }

    @Test
    public void testValuesKeepTheirType() {
        Metadata metadata = new Metadata("CycloneDX", "1.6");
        metadata.set("version", Long.valueOf(1));
        metadata.set("complete", Boolean.TRUE);
        Map<String,Object> flat = metadata.flatten();
        assertEquals(Long.valueOf(1), flat.get("version"));
        assertEquals(Boolean.TRUE, flat.get("complete"));
    }

    @Test
    public void testEmptyObjectsAndArraysCarryNoValue() {
        Metadata metadata = new Metadata("CycloneDX", "1.6");
        metadata.set("empty", new LinkedHashMap<String,Object>());
        metadata.set("none", new ArrayList<String>());
        metadata.set("kept", "value");
        Map<String,Object> flat = metadata.flatten();
        assertEquals(Arrays.asList("format", "formatVersion", "kept"), new ArrayList<>(flat.keySet()));
    }

    @Test
    public void testNullsAreIgnored() {
        Metadata metadata = new Metadata(null, null);
        metadata.set("key", null);
        metadata.set(null, "value");
        metadata.set("  ", "value");
        assertTrue(metadata.isEmpty());
        assertTrue(metadata.flatten().isEmpty());
    }

    // ---------------------------------------------------------------- every SBOM in the test resources

    @Test
    public void testEverySbomHasMetadata() throws Exception {
        for (String resource : TestResources.ALL) {
            DomainModel model = TestResources.model(resource);
            Metadata metadata = model.getSbom().getMetadata();
            assertNotNull(metadata, resource);
            assertTrue("CycloneDX".equals(metadata.getFormat()) || "SPDX".equals(metadata.getFormat()),
                    resource + " has the format " + metadata.getFormat());
            assertNotNull(metadata.getFormatVersion(), resource + " has no format version");
            assertFalse(metadata.isEmpty(), resource + " has no metadata entries");

            Map<String,Object> flat = metadata.flatten();
            assertEquals(metadata.getFormat(), flat.get("format"), resource);
            assertEquals(metadata.getFormatVersion(), flat.get("formatVersion"), resource);
            // the parts of the document that are represented in the domain model are not repeated
            for (String key : flat.keySet()) {
                for (String excluded : Arrays.asList("components.", "dependencies.", "vulnerabilities.",
                        "packages.", "relationships.", "metadata.component.")) {
                    assertFalse(key.startsWith(excluded), resource + " reports " + key + " as metadata");
                }
            }
        }
    }

    @Test
    public void testTheFormatOfEverySbom() throws Exception {
        assertEquals("1.6", metadataOf(TestResources.FLASK_CYCLONEDX_JSON).get("formatVersion"));
        assertEquals("1.6", metadataOf(TestResources.FLASK_CYCLONEDX_XML).get("formatVersion"));
        assertEquals("1.6", metadataOf(TestResources.DEMO_APP_CYCLONEDX_JSON).get("formatVersion"));
        assertEquals("1.6", metadataOf(TestResources.DUPLICATES_CYCLONEDX_JSON).get("formatVersion"));
        assertEquals("1.6", metadataOf(TestResources.VULNERABILITIES_CYCLONEDX_JSON).get("formatVersion"));
        assertEquals("1.6", metadataOf(TestResources.DALEQ_CYCLONEDX_JSON).get("formatVersion"));
        assertEquals("SPDX-2.3", metadataOf(TestResources.FLASK_SPDX_JSON).get("formatVersion"));
        assertEquals("SPDX-2.3", metadataOf(TestResources.DUPLICATES_SPDX_JSON).get("formatVersion"));
        assertEquals("SPDX", metadataOf(TestResources.FLASK_SPDX_JSON).get("format"));
        assertEquals("CycloneDX", metadataOf(TestResources.DALEQ_CYCLONEDX_JSON).get("format"));
    }

    // ---------------------------------------------------------------- CycloneDX

    @Test
    public void testCycloneDXDocumentMetadata() throws Exception {
        Map<String,Object> flat = metadataOf(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertEquals("CycloneDX", flat.get("bomFormat"));
        assertEquals("1.6", flat.get("specVersion"));
        assertEquals("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", flat.get("serialNumber"));
        assertEquals(Long.valueOf(1), flat.get("version"));
        assertEquals("2026-01-15T09:00:00Z", flat.get("metadata.timestamp"));
        // the metadata component is the root of the SBOM, it is not repeated as metadata
        assertNull(flat.get("metadata.component.name"));
    }

    /** The tools that produced and enriched a document, the example this format was designed for. */
    @Test
    public void testCycloneDXTools() throws Exception {
        Map<String,Object> flat = metadataOf(TestResources.DALEQ_CYCLONEDX_JSON);
        assertEquals("pkg:npm/@cyclonedx/cdxgen@12.8.4", flat.get("metadata.tools.components.1.bom-ref"));
        assertEquals("cdxgen", flat.get("metadata.tools.components.1.name"));
        assertEquals("12.8.4", flat.get("metadata.tools.components.1.version"));
        assertEquals("grype", flat.get("metadata.tools.components.2.name"));
        assertEquals("parlay", flat.get("metadata.tools.components.3.name"));
        assertEquals("build", flat.get("metadata.lifecycles.1.phase"));
        assertEquals("OWASP Foundation", flat.get("metadata.authors.1.name"));
        assertEquals("cdx:bom:componentTypes", flat.get("metadata.properties.1.name"));
    }

    /** The XML serialisation must produce the same metadata as the JSON one. */
    @Test
    public void testCycloneDXXmlMetadata() throws Exception {
        Map<String,Object> flat = metadataOf(TestResources.FLASK_CYCLONEDX_XML);
        assertEquals("CycloneDX", flat.get("format"));
        assertEquals("1.6", flat.get("formatVersion"));
        assertEquals("urn:uuid:7bf140df-fb4b-448d-800e-25675b42858e", flat.get("serialNumber"));
        assertNotNull(flat.get("metadata.timestamp"));
        assertEquals("cyclonedx-py", flat.get("metadata.tools.components.1.name"));
        assertEquals("7.3.1", flat.get("metadata.tools.components.1.version"));
    }

    // ---------------------------------------------------------------- SPDX

    @Test
    public void testSpdxCreationInfo() throws Exception {
        Map<String,Object> flat = metadataOf(TestResources.DUPLICATES_SPDX_JSON);
        assertEquals("SPDX-2.3", flat.get("spdxVersion"));
        assertEquals("SPDXRef-DOCUMENT", flat.get("SPDXID"));
        assertEquals("CC0-1.0", flat.get("dataLicense"));
        assertEquals("sbomble-spdx-demo", flat.get("name"));
        assertEquals("https://github.com/jensdietrich/sbomble/spdx/sbomble-spdx-demo-1.0.0",
                flat.get("documentNamespace"));
        assertEquals("2026-01-15T09:00:00Z", flat.get("creationInfo.created"));
        assertEquals("Tool: sbomble-testdata-1.0", flat.get("creationInfo.creators.1"));
        assertEquals("Person: Jens Dietrich", flat.get("creationInfo.creators.2"));
        assertEquals("3.21", flat.get("creationInfo.licenseListVersion"));
    }

    @Test
    public void testSpdxCreationInfoOfAGeneratedDocument() throws Exception {
        Map<String,Object> flat = metadataOf(TestResources.FLASK_SPDX_JSON);
        assertEquals("Python-flask", flat.get("name"));
        assertEquals("Tool: sbom4python-0.12.6", flat.get("creationInfo.creators.1"));
        assertNotNull(flat.get("creationInfo.created"));
        // the licensing information is represented as licenses in the model, not as metadata
        List<String> keys = new ArrayList<>(flat.keySet());
        for (String key : keys) {
            assertFalse(key.startsWith("hasExtractedLicensingInfos"), key);
        }
    }

    // ---------------------------------------------------------------- the metadata summary

    /**
     * The summary of a document produced by cdxgen and enriched by grype and parlay: it names the three
     * tools, and links to the specification of the format.
     */
    @Test
    public void testSummaryNamesTheToolsAndLinksToTheSpecification() throws Exception {
        String summary = summaryOf(TestResources.DALEQ_CYCLONEDX_JSON, US);
        assertTrue(summary.startsWith("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), created "),
                summary);
        assertTrue(summary.endsWith(", tools: " + DALEQ_TOOLS), summary);
        assertTrue(summary.contains("8:27:58"), summary);
        assertTrue(summary.contains("UTC"), summary);
    }

    /**
     * The same instant, written for a German and for a New Zealand reader.
     *
     * <p>Exactly how a locale spells a date is the CLDR data of the JDK, and that changes between JDK
     * versions -- en-NZ writes "24/08/2026" on one and "24 Aug 2026" on another. The test therefore pins
     * what the locale is responsible for (a 24 hour clock here, a 12 hour clock there, the same instant,
     * the same zone) rather than the spelling a particular JDK happens to use.</p>
     */
    @Test
    public void testSummaryIsWrittenForTheGivenLocale() throws Exception {
        String german = summaryOf(TestResources.DALEQ_CYCLONEDX_JSON, GERMANY);
        String newZealand = summaryOf(TestResources.DALEQ_CYCLONEDX_JSON, Locale.forLanguageTag("en-NZ"));

        assertEquals("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), "
                + "created 24.08.2026, 20:27:58 UTC, "
                + "tools: " + DALEQ_TOOLS, german);
        assertNotEquals(german, newZealand);
        assertTrue(german.contains("20:27:58"), german);          // a 24 hour clock
        assertTrue(newZealand.contains("8:27:58"), newZealand);   // a 12 hour clock
        assertTrue(newZealand.contains("2026"), newZealand);
        // whatever the locale, the instant and the zone of the document are the same
        assertTrue(newZealand.contains(" UTC, tools: " + DALEQ_TOOLS),
                newZealand);
    }

    /** Without a locale the summary is written for en-US. */
    @Test
    public void testSummaryDefaultsToEnUs() throws Exception {
        assertEquals(summaryOf(TestResources.DALEQ_CYCLONEDX_JSON, US),
                summaryOf(TestResources.DALEQ_CYCLONEDX_JSON, null));
    }

    /**
     * SPDX declares its version as "SPDX-2.3" and names its tools in creationInfo.creators; the creators
     * that are people are not tools.
     */
    @Test
    public void testSummaryOfAnSpdxDocument() throws Exception {
        assertEquals("[SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/), "
                + "created 15.01.2026, 09:00:00 UTC, tools: sbomble-testdata 1.0",
                summaryOf(TestResources.DUPLICATES_SPDX_JSON, GERMANY));
        assertFalse(summaryOf(TestResources.DUPLICATES_SPDX_JSON, US).contains("Jens Dietrich"));
        assertTrue(summaryOf(TestResources.FLASK_SPDX_JSON, US).endsWith("tools: sbom4python 0.12.6"));
    }

    /** The time zone the document recorded the time in is kept, and named. */
    @Test
    public void testSummaryKeepsTheTimeZoneOfTheDocument() {
        Sbom sbom = sbom("CycloneDX", "1.6");
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", "2026-08-26T04:20:38.045212+02:00");
        sbom.getMetadata().set("metadata", metadata);
        assertTrue(sbom.getMetadataSummary(GERMANY).contains("created 26.08.2026, 04:20:38 UTC+02:00"),
                sbom.getMetadataSummary(GERMANY));
    }

    /** The XML serialisation carries the same metadata, so it summarises the same way. */
    @Test
    public void testSummaryOfAnXmlDocument() throws Exception {
        String summary = summaryOf(TestResources.FLASK_CYCLONEDX_XML, US);
        assertTrue(summary.startsWith("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/)"), summary);
        assertTrue(summary.endsWith("tools: cyclonedx-py 7.3.1, cyclonedx-python-lib 11.12.0"), summary);
    }

    @Test
    public void testSummaryWithoutTools() throws Exception {
        assertEquals("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), "
                + "created 15.01.2026, 09:00:00 UTC, tools: none recorded",
                summaryOf(TestResources.DUPLICATES_CYCLONEDX_JSON, GERMANY));
    }

    @Test
    public void testSummaryWithoutACreationTime() {
        Sbom sbom = sbom("CycloneDX", "1.6");
        assertEquals("[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), "
                + "created at a time this SBOM does not record, tools: none recorded",
                sbom.getMetadataSummary(US));
    }

    /** A version of a format that is not known has no link to a specification. */
    @Test
    public void testSummaryOfAnUnknownFormatVersion() {
        String summary = sbom("CycloneDX", "9.9").getMetadataSummary(US);
        assertTrue(summary.startsWith("CycloneDX 9.9, created"), summary);
        assertFalse(summary.contains("http"), summary);
    }

    /** A creation time this application cannot read is reported unchanged rather than dropped. */
    @Test
    public void testSummaryKeepsAnUnreadableCreationTime() {
        Sbom sbom = sbom("CycloneDX", "1.6");
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", "yesterday afternoon");
        sbom.getMetadata().set("metadata", metadata);
        assertTrue(sbom.getMetadataSummary(US).contains("created yesterday afternoon,"),
                sbom.getMetadataSummary(US));
    }

    /** A local time without a zone is read as UTC. */
    @Test
    public void testSummaryOfATimeWithoutAZone() {
        Sbom sbom = sbom("CycloneDX", "1.6");
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", "2026-01-15T09:00:00");
        sbom.getMetadata().set("metadata", metadata);
        assertTrue(sbom.getMetadataSummary(GERMANY).contains("created 15.01.2026, 09:00:00 UTC"),
                sbom.getMetadataSummary(GERMANY));
    }

    /** CycloneDX 1.4 and earlier record the tools as an array rather than under components. */
    @Test
    public void testToolsOfAnOlderCycloneDXDocument() {
        Sbom sbom = sbom("CycloneDX", "1.4");
        Map<String,Object> tool = new LinkedHashMap<>();
        tool.put("vendor", "CycloneDX");
        tool.put("name", "cyclonedx-maven-plugin");
        tool.put("version", "2.7.9");
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("tools", Arrays.asList(tool));
        sbom.getMetadata().set("metadata", metadata);
        List<Metadata.Tool> tools = sbom.getMetadata().getTools();
        assertEquals(1, tools.size());
        assertEquals("cyclonedx-maven-plugin", tools.get(0).getName());
        assertEquals("2.7.9", tools.get(0).getVersion());
        assertEquals("cyclonedx-maven-plugin 2.7.9", tools.get(0).toString());
        // not one of the tools sbomble knows, so it has no link
        assertNull(tools.get(0).getHomePage());
        // not a tool sbomble knows, so it is written without a link
        assertTrue(sbom.getMetadataSummary(US).endsWith("tools: cyclonedx-maven-plugin 2.7.9"));
    }

    /**
     * The tools that commonly produce or enrich an SBOM are linked to their home page, so that a reader
     * can look up what made the document.
     */
    @Test
    public void testKnownToolsAreLinkedToTheirHomePage() throws Exception {
        List<Metadata.Tool> tools = TestResources.model(TestResources.DALEQ_CYCLONEDX_JSON)
                .getSbom().getMetadata().getTools();
        assertEquals(3, tools.size());
        assertEquals("cdxgen", tools.get(0).getName());
        assertEquals("https://github.com/CycloneDX/cdxgen", tools.get(0).getHomePage());
        assertEquals("grype", tools.get(1).getName());
        assertEquals("https://github.com/anchore/grype", tools.get(1).getHomePage());
        assertEquals("parlay", tools.get(2).getName());
        assertEquals("https://github.com/snyk/parlay", tools.get(2).getHomePage());
        // the document records parlay's version as "unknown", which says no more than omitting it
        assertNull(tools.get(2).getVersion());
        assertEquals("parlay", tools.get(2).toString());
    }

    /** A version the document does not know is not written at all. */
    @Test
    public void testAnUnknownVersionIsNotShown() {
        assertEquals("tool", toolOf("tool", "unknown").toString());
        assertEquals("tool", toolOf("tool", "UNKNOWN").toString());
        assertEquals("tool", toolOf("tool", "  unknown  ").toString());
        assertEquals("tool", toolOf("tool", "").toString());
        assertEquals("tool", toolOf("tool", null).toString());
        assertNull(toolOf("tool", "unknown").getVersion());
        // a version the document does know is written
        assertEquals("tool 1.2.3", toolOf("tool", "1.2.3").toString());
        assertEquals("1.2.3", toolOf("tool", "1.2.3").getVersion());
    }

    private Metadata.Tool toolOf(String name, String version) {
        Sbom sbom = sbom("CycloneDX", "1.6");
        Map<String,Object> tool = new LinkedHashMap<>();
        tool.put("name", name);
        if (version != null) {
            tool.put("version", version);
        }
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("tools", Arrays.asList(tool));
        sbom.getMetadata().set("metadata", metadata);
        return sbom.getMetadata().getTools().get(0);
    }

    /** The home pages of the tools sbomble knows, whatever case the document writes their name in. */
    @Test
    public void testTheToolsSbombleKnows() {
        assertEquals("https://github.com/CycloneDX/cdxgen", homePageOf("cdxgen"));
        assertEquals("https://github.com/anchore/syft", homePageOf("syft"));
        assertEquals("https://github.com/anchore/grype", homePageOf("Grype"));
        assertEquals("https://github.com/aquasecurity/trivy", homePageOf("trivy"));
        assertEquals("https://github.com/devops-kung-fu/bomber", homePageOf("bomber"));
        assertEquals("https://github.com/snyk/parlay", homePageOf("Parlay"));
        // a tool that is not in the table simply has no link
        assertNull(homePageOf("cyclonedx-py"));
        assertNull(homePageOf(""));
    }

    /** An SPDX document names its tools in creationInfo.creators, and they are linked the same way. */
    @Test
    public void testAnSpdxToolIsLinkedToo() {
        Sbom sbom = sbom("SPDX", "SPDX-2.3");
        Map<String,Object> creationInfo = new LinkedHashMap<>();
        creationInfo.put("creators", Arrays.asList("Tool: syft-1.18.1", "Person: Jens Dietrich"));
        sbom.getMetadata().set("creationInfo", creationInfo);
        List<Metadata.Tool> tools = sbom.getMetadata().getTools();
        assertEquals(1, tools.size());
        assertEquals("syft", tools.get(0).getName());
        assertEquals("1.18.1", tools.get(0).getVersion());
        assertTrue(sbom.getMetadataSummary(US)
                .endsWith("tools: [syft 1.18.1](https://github.com/anchore/syft)"),
                sbom.getMetadataSummary(US));
    }

    private String homePageOf(String name) {
        Sbom sbom = sbom("CycloneDX", "1.6");
        Map<String,Object> tool = new LinkedHashMap<>();
        tool.put("name", name);
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("tools", Arrays.asList(tool));
        sbom.getMetadata().set("metadata", metadata);
        return sbom.getMetadata().getTools().get(0).getHomePage();
    }

    @Test
    public void testSpecificationUrls() {
        assertEquals("https://cyclonedx.org/docs/1.6/json/",
                new Metadata("CycloneDX", "1.6").getSpecificationUrl());
        assertEquals("https://cyclonedx.org/docs/1.4/json/",
                new Metadata("CycloneDX", "1.4").getSpecificationUrl());
        assertEquals("https://spdx.github.io/spdx-spec/v2.3/",
                new Metadata("SPDX", "SPDX-2.3").getSpecificationUrl());
        assertEquals("https://spdx.github.io/spdx-spec/v2.2.2/",
                new Metadata("SPDX", "SPDX-2.2").getSpecificationUrl());
        assertEquals("https://spdx.github.io/spdx-spec/v3.0/",
                new Metadata("SPDX", "SPDX-3.0").getSpecificationUrl());
        // a version that was released after this build, and a format that is not known
        assertNull(new Metadata("CycloneDX", "9.9").getSpecificationUrl());
        assertNull(new Metadata("SPDX", "SPDX-9.9").getSpecificationUrl());
        assertNull(new Metadata("SWID", "1.0").getSpecificationUrl());
        assertNull(new Metadata(null, null).getSpecificationUrl());
    }

    /** Every SBOM in the test resources summarises, on one line, with a specification and its tools. */
    @Test
    public void testEverySbomHasASummary() throws Exception {
        for (String resource : TestResources.ALL) {
            String summary = summaryOf(resource, US);
            assertNotNull(summary, resource);
            assertFalse(summary.trim().isEmpty(), resource);
            assertEquals(1, summary.split("\\n").length, resource + " summarises on more than one line");
            String format = TestResources.model(resource).getSbom().getFormat();
            // every fixture is in a version of a format whose specification is known, so every summary
            // starts with the format linked to it
            assertTrue(summary.startsWith("[" + format + " "), resource + " summarises as " + summary);
            assertTrue(summary.contains("](http"), resource + " has no link to a specification: " + summary);
            assertTrue(summary.contains(", created "), resource + " summarises as " + summary);
            assertTrue(summary.contains(", tools: "), resource + " summarises as " + summary);
        }
    }
}
