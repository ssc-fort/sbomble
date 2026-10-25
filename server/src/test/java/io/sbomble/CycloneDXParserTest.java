/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for importing recent CycloneDX documents (1.6, JSON and XML).
 *
 * @author jens dietrich
 */
public class CycloneDXParserTest {

    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    private static final String JSOUP = "pkg:maven/org.jsoup/jsoup@1.22.1?type=jar";
    private static final String SPRING_CORE = "pkg:maven/org.springframework/spring-core@7.0.5?type=jar";

    @Test
    public void testImportGeneratedSbom() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        Sbom sbom = model.getSbom();
        assertEquals("CycloneDX", sbom.getFormat());
        assertEquals("1.6", sbom.getSpecVersion());
        // 14 components plus the root component generated for a document without a metadata component
        assertEquals(15, model.getComponents().size());
        assertEquals(0, model.getDuplicatedComponents().size());
        assertTrue(model.hasComponent("pkg:pypi/flask@2.3.3"));
        assertEquals("Flask", model.getComponent("pkg:pypi/flask@2.3.3").getName());
        assertEquals("2.3.3", model.getComponent("pkg:pypi/flask@2.3.3").getVersion());
    }

    @Test
    public void testDependencyRelationshipsAreImported() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        Component flask = model.getComponent("pkg:pypi/flask@2.3.3");
        Set<String> dependencies = new TreeSet<>();
        for (Component dependency : flask.getDependencies()) {
            dependencies.add(dependency.getId());
        }
        assertEquals(new TreeSet<>(Arrays.asList(
                "pkg:pypi/blinker@1.9.0",
                "pkg:pypi/click@8.4.2",
                "pkg:pypi/itsdangerous@2.2.0",
                "pkg:pypi/jinja2@3.1.6",
                "pkg:pypi/werkzeug@3.1.8")), dependencies);
    }

    /** A document without a metadata component gets a generated root, all components are attached to it. */
    @Test
    public void testGeneratedRootReachesAllComponents() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        Component root = model.getSbom().getRoot();
        assertNotNull(root);
        assertTrue(root.hasPseudoId());
        assertEquals(model.getComponents().size(), TestResources.reachable(root).size());
    }

    @Test
    public void testRootComponentOfADocumentWithMetadata() throws Exception {
        DomainModel model = TestResources.model(TestResources.DEMO_APP_CYCLONEDX_JSON);
        Component root = model.getSbom().getRoot();
        assertEquals("sbomble-demo-app", root.getName());
        assertEquals("0.1.0", root.getVersion());
        // the root component has no purl, so it gets a pseudo id derived from its name and version
        assertEquals("pseudoid:component:sbomble-demo-app@0.1.0", root.getId());
        assertEquals(1, root.getLicenses().size());
        assertEquals("Apache-2.0", root.getLicenses().iterator().next().getId());
    }

    /** The XML and the JSON serialisation of the same document must produce the same components. */
    @Test
    public void testXmlAndJsonSerialisationsAgree() throws Exception {
        DomainModel fromJson = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        DomainModel fromXml = TestResources.model(TestResources.FLASK_CYCLONEDX_XML);
        assertEquals(purls(fromJson), purls(fromXml));
        assertFalse(purls(fromXml).isEmpty());

        Component flaskFromXml = fromXml.getComponent("pkg:pypi/flask@2.3.3");
        assertEquals("Flask", flaskFromXml.getName());
        assertEquals("2.3.3", flaskFromXml.getVersion());
        assertEquals(5, flaskFromXml.getDependencies().size());
        assertEquals(1, flaskFromXml.getLicenses().size());
    }

    @Test
    public void testXmlImportKeepsExternalReferences() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_XML);
        Component werkzeug = model.getComponent("pkg:pypi/werkzeug@3.1.8");
        assertNotNull(werkzeug);
        assertNotNull(werkzeug.getProperty("externalReferences"));
        assertTrue(werkzeug.getProperty("externalReferences") instanceof List);
    }

    @Test
    public void testDuplicatedComponents() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertEquals(4, model.getComponents().size());
        assertEquals(1, model.getDuplicatedComponents().size());

        Component lang3 = model.getComponent(COMMONS_LANG3);
        assertFalse(lang3.isDuplicate());
        assertEquals(1, lang3.getDuplicates().size());
        assertEquals(2, lang3.getDuplicateCount());

        DuplicatedComponent duplicate = lang3.getDuplicates().get(0);
        assertTrue(duplicate.isDuplicate());
        assertEquals(COMMONS_LANG3, duplicate.getId());
        assertEquals(1, duplicate.getDuplicateNumber());
        assertEquals(2, duplicate.getDuplicateCount());
        assertTrue(duplicate.getDuplicateCount() > duplicate.getDuplicateNumber());
        assertEquals(lang3, duplicate.getOriginal());
        assertEquals(lang3, duplicate.getCanonicalComponent());

        // the duplicate keeps the properties of the entry it was imported from
        assertEquals("a second entry for a component that is already part of this SBOM",
                duplicate.getStringProperty("description"));
        assertNull(lang3.getStringProperty("description"));
        // the duplicate occurs in the dependency graph where the SBOM placed it
        Component middleware = model.getComponent("pkg:maven/io.github.jensdietrich/middleware@2.1.0");
        assertEquals(1, middleware.getDependencies().size());
        assertEquals(duplicate, middleware.getDependencies().get(0));
    }

    /**
     * Whether attachOrphans gives the root an edge to an unreachable duplicate.
     * component it duplicates is reachable, so the document is not hiding it 
     */
    @Test
    @Disabled("if a duplicate that is unreachable is an orphan")
    public void testADuplicateNoEdgeReaches() {
        // two listings of one purl, one edge from the root to the first
    }

    @Test
    public void testComponentWithoutPurlOrCpeGetsAPseudoId() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Component legacy = model.getComponent("pseudoid:component:legacy-utils@0.9");
        assertNotNull(legacy);
        assertTrue(legacy.hasPseudoId());
        assertEquals("legacy-utils", legacy.getName());
    }

    @Test
    public void testPropertiesRetainTheOrderOfTheDocument() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Component root = model.getSbom().getRoot();
        assertEquals(Arrays.asList("bom-ref", "type", "group", "name", "version", "purl"),
                new ArrayList<>(root.getProperties().keySet()));
    }

    @Test
    public void testLicenseExpressionsAreSplit() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Component legacy = model.getComponent("pseudoid:component:legacy-utils@0.9");
        Set<String> licenses = new TreeSet<>();
        for (io.sbomble.model.License license : legacy.getLicenses()) {
            licenses.add(license.getId());
        }
        assertEquals(new TreeSet<>(Arrays.asList("Apache-2.0", "MIT")), licenses);
        // the expression is what the licenses relationship was read from, it is not also a property
        assertNull(legacy.getProperty("licenseExpression"));
        // licenses are shared, the model has one license node per short name
        assertEquals(2, model.getLicenses().size());
    }

    @Test
    public void testVulnerabilities() throws Exception {
        DomainModel model = TestResources.model(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertEquals(2, model.getVulnerabilities().size());

        Vulnerability log4Shell = model.getVulnerability("CVE-2021-44228");
        assertNotNull(log4Shell);
        assertNotNull(log4Shell.getProperty("ratings"));
        assertNotNull(log4Shell.getProperty("cwes"));
        // the affects relationship is represented in the model, not as a property
        assertNull(log4Shell.getProperty("affects"));

        Component log4j = model.getComponent(LOG4J);
        assertNotNull(log4j);
        assertTrue(log4j.getVulnerabilities().contains(log4Shell));
        assertTrue(log4Shell.getAffectedComponents().contains(log4j));

        // a vulnerability that only has an advisory id keeps that id
        assertNotNull(model.getVulnerability("GHSA-p6mc-m468-83gg"));
    }

    /**
     * Tools that enrich an SBOM rewrite the references they emit: the vulnerability scanner that produced
     * this document reports findings against a purl that carries a "package-id" qualifier the components
     * themselves do not have. Such a reference must still resolve to the component it means.
     */
    @Test
    public void testVulnerabilitiesWithRewrittenReferences() throws Exception {
        DomainModel model = TestResources.model(TestResources.DALEQ_CYCLONEDX_JSON);
        assertEquals(2, model.getVulnerabilities().size());

        Vulnerability jsoupAdvisory = model.getVulnerability("GHSA-pmhh-3w7g-xqp8");
        Component jsoup = model.getComponent(JSOUP);
        assertNotNull(jsoupAdvisory);
        assertNotNull(jsoup);
        assertTrue(jsoup.getVulnerabilities().contains(jsoupAdvisory));
        assertTrue(jsoupAdvisory.getAffectedComponents().contains(jsoup));

        Vulnerability springAdvisory = model.getVulnerability("GHSA-659m-px2c-25wj");
        Component springCore = model.getComponent(SPRING_CORE);
        assertNotNull(springAdvisory);
        assertNotNull(springCore);
        assertTrue(springCore.getVulnerabilities().contains(springAdvisory));

        // the rewritten reference must not have created a component of its own
        assertEquals(34, model.getComponents().size());
        for (String id : model.getComponents().keySet()) {
            assertFalse(id.contains("package-id"), "a rewritten reference became a component: " + id);
        }
    }

    /**
     * The fallback only applies when it is unambiguous: if two components share their coordinates and
     * differ only in their qualifiers, a reference by coordinates alone is not resolved to either.
     */
    @Test
    public void testAmbiguousReferencesAreNotGuessed() throws Exception {
        String document = "{"
                + "\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
                + "\"metadata\":{\"component\":{\"bom-ref\":\"root\",\"type\":\"application\","
                + "\"name\":\"demo\",\"version\":\"1.0\"}},"
                + "\"components\":["
                + "{\"bom-ref\":\"a\",\"type\":\"library\",\"name\":\"lib\",\"version\":\"1.0\","
                + "\"purl\":\"pkg:maven/g/lib@1.0?type=jar\"},"
                + "{\"bom-ref\":\"b\",\"type\":\"library\",\"name\":\"lib\",\"version\":\"1.0\","
                + "\"purl\":\"pkg:maven/g/lib@1.0?type=pom\"}],"
                + "\"dependencies\":[{\"ref\":\"root\",\"dependsOn\":[\"a\",\"b\"]}],"
                + "\"vulnerabilities\":[{\"id\":\"CVE-2024-9999\","
                + "\"affects\":[{\"ref\":\"pkg:maven/g/lib@1.0?package-id=x\"}]}]}";
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "ambiguous.json", model);

        // the two components are distinct, and neither is claimed by the ambiguous reference
        assertEquals(3, model.getComponents().size());
        Vulnerability vulnerability = model.getVulnerability("CVE-2024-9999");
        assertNotNull(vulnerability);
        assertTrue(vulnerability.getAffectedComponents().isEmpty());
    }

    /**
     * A nested component is part of the component it is nested in, and a document can state that as well
     * as a dependency graph: cdxgen lists the source files of a package as components nested in it and
     * also writes a "dependencies" array. bom minimized from cdx#cdxgen#piranha.json, which nests 902 components and states 1,409
     * dependencies.
     */
    @Test
    public void testNestingIsReadNextToADependencyGraph() throws Exception {
        String document = "{"
                + "\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
                + "\"metadata\":{\"component\":{\"bom-ref\":\"root\",\"type\":\"application\","
                + "\"name\":\"piranha\",\"version\":\"1.0\"}},"
                + "\"components\":["
                + "{\"bom-ref\":\"pkg:cargo/anstream@0.6.15\",\"type\":\"library\",\"name\":\"anstream\","
                + "\"version\":\"0.6.15\",\"purl\":\"pkg:cargo/anstream@0.6.15\","
                + "\"components\":[{\"name\":\"lib.rs\",\"type\":\"file\"}]},"
                + "{\"bom-ref\":\"pkg:cargo/anstyle@1.0.8\",\"type\":\"library\",\"name\":\"anstyle\","
                + "\"version\":\"1.0.8\",\"purl\":\"pkg:cargo/anstyle@1.0.8\"}],"
                + "\"dependencies\":[{\"ref\":\"root\",\"dependsOn\":[\"pkg:cargo/anstream@0.6.15\"]},"
                + "{\"ref\":\"pkg:cargo/anstream@0.6.15\",\"dependsOn\":[\"pkg:cargo/anstyle@1.0.8\"]}]}";
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "nesting.json", model);

        Component anstream = model.getComponent("pkg:cargo/anstream@0.6.15");
        Component file = model.getComponent("pseudoid:component:lib.rs");
        assertNotNull(file);
        assertTrue(anstream.getDependencies().contains(file), "the document nests the file in anstream");
        // the nesting is what puts it there, not attachOrphans having nowhere else to put it
        assertFalse(model.getSbom().getRoot().getDependencies().contains(file));
        // and what the graph states is read as well
        assertTrue(anstream.getDependencies().contains(model.getComponent("pkg:cargo/anstyle@1.0.8")));
    }

    @Test
    public void testPurlIsPreferredOverCpe() throws Exception {
        DomainModel model = TestResources.model(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        Component log4j = model.getComponent(LOG4J);
        assertNotNull(log4j);
        // the CPE is retained as a property
        assertEquals("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", log4j.getStringProperty("cpe"));
    }

    private Set<String> purls(DomainModel model) {
        Set<String> purls = new LinkedHashSet<>();
        for (String id : model.getComponents().keySet()) {
            if (id.startsWith("pkg:")) {
                purls.add(id);
            }
        }
        return purls;
    }
}
