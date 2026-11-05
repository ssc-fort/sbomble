/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.Dependency;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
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

    /** A dependsOn is a dependency, the same kind the SPDX relationship of that name states. */
    @Test
    public void testDependsOnEdgesDependOn() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        Component flask = model.getComponent("pkg:pypi/flask@2.3.3");
        assertEquals(5, flask.getDependencyEdges().size());
        for (Dependency edge : flask.getDependencyEdges()) {
            assertEquals(Dependency.DEPENDS_ON, edge.type(), edge.target().getId());
        }
    }

    /** Nesting states containment, and the root edge sbomble adds itself states no kind. */
    @Test
    public void testNestedComponentsAreContained() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {
                    "component": {
                      "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"
                    }
                  },
                  "components": [
                    {
                      "bom-ref": "outer", "type": "library", "name": "outer", "version": "1.0",
                      "purl": "pkg:maven/g/outer@1.0",
                      "components": [
                        {
                          "bom-ref": "inner", "type": "library", "name": "inner", "version": "1.0",
                          "purl": "pkg:maven/g/inner@1.0"
                        }
                      ]
                    }
                  ]
                }
                """;
        DomainModel model = new DomainModel();
        Sbom sbom = new SBOMParser().parse(document.getBytes("UTF-8"), "nested.json", model);

        Component outer = model.getComponent("pkg:maven/g/outer@1.0");
        List<Dependency> nested = outer.getDependencyEdges();
        assertEquals(1, nested.size());
        assertEquals("pkg:maven/g/inner@1.0", nested.get(0).target().getId());
        assertEquals(Dependency.CONTAINS, nested.get(0).type());

        List<Dependency> fromRoot = sbom.getRoot().getDependencyEdges();
        assertEquals(1, fromRoot.size());
        assertEquals(outer, fromRoot.get(0).target());
        assertEquals(Dependency.UNSPECIFIED, fromRoot.get(0).type());
    }

    /** Containment is stated by nesting, and is not lost when the document also states a graph. */
    @Test
    public void testNestingAndADependencyGraphAreBothKept() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {
                    "component": {
                      "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"
                    }
                  },
                  "components": [
                    {
                      "bom-ref": "outer", "type": "library", "name": "outer", "version": "1.0",
                      "purl": "pkg:maven/g/outer@1.0",
                      "components": [
                        {
                          "bom-ref": "inner", "type": "library", "name": "inner", "version": "1.0",
                          "purl": "pkg:maven/g/inner@1.0"
                        }
                      ]
                    }
                  ],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["outer"]},
                    {"ref": "outer", "dependsOn": ["inner"]}
                  ]
                }
                """;
        DomainModel model = new DomainModel();
        Sbom sbom = new SBOMParser().parse(document.getBytes("UTF-8"), "nested-and-graph.json", model);

        Component outer = model.getComponent("pkg:maven/g/outer@1.0");
        Component inner = model.getComponent("pkg:maven/g/inner@1.0");
        // the graph states the dependency, the nesting states the containment, inner is one dependency
        assertEquals(Arrays.asList(inner), outer.getDependencies());
        List<String> kinds = new ArrayList<>();
        for (Dependency edge : outer.getDependencyEdges()) {
            kinds.add(edge.type());
        }
        assertEquals(Arrays.asList(Dependency.DEPENDS_ON, Dependency.CONTAINS), kinds);

        // inner is reachable, so it is not attached to the root a second time
        assertEquals(Arrays.asList(outer), sbom.getRoot().getDependencies());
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
     * cdxgen writes a dependency graph whose root entry is a reference it never declares as a component:
     * pkg:golang/main, pkg:npm/app, pkg:pypi/app@latest. The reference is resolved against the model
     * rather than the document, so a component stands in for what the document did not declare, and the
     * edge is kept. The component it stands for is not one of the document's own components.
     *
     * <p>A reference whose target rather than source is undeclared goes through the same
     * resolveReference. The rule is to invent only from a reference that carries a global identity;
     * resolveReference does not check that the ref is a purl.
     */
    @Test
    public void testAnUndeclaredSourceReferenceIsResolvedAgainstTheModel() throws Exception {
        // pkg:golang/main is the source of the edge and is not among the components
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "0day", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "pkg:golang/github.com/kataras/golog@v0.1.7", "type": "library",
                     "name": "golog", "version": "v0.1.7",
                     "purl": "pkg:golang/github.com/kataras/golog@v0.1.7"}],
                  "dependencies": [
                    {"ref": "pkg:golang/main",
                     "dependsOn": ["pkg:golang/github.com/kataras/golog@v0.1.7"]}]
                }
                """;
        DomainModel model = new DomainModel();
        Sbom sbom = new SBOMParser().parse(document.getBytes("UTF-8"), "undeclared-source.json", model);

        Component main = model.getComponent("pkg:golang/main");
        assertNotNull(main, "the undeclared reference is resolved against the model");
        assertTrue(main.isPlaceholder(), "the stand-in is a placeholder, not an imported component");
        // it is in the model, but it is not a component this document declared
        assertFalse(sbom.getImportedComponents().contains(main),
                "the stand-in is outside the components of the document");
        Component golog = model.getComponent("pkg:golang/github.com/kataras/golog@v0.1.7");
        assertTrue(sbom.getImportedComponents().contains(golog));

        // and the edge the document stated is kept, from the stand-in to the declared component
        assertTrue(main.getDependencies().contains(golog), "the edge is kept");

        // attachOrphans walks the imported components only, so the stand-in never reaches the root
        assertFalse(sbom.getRoot().getDependencies().contains(main));
    }

    /**
     * A component's bom-ref carries a package-id qualifier and is then listed in its own dependsOn, so
     * the document states that the component depends on itself. Component.addDependency drops that edge,
     * and drops a repeated one with it, so dependencies stay a set of other components.
     *
     */
    @Test
    public void testAComponentDependingOnItself() throws Exception {
        // the last entry lists attrs' own ref, and lists six twice
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application",
                    "name": "atomic-red-team", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "pkg:pypi/attrs@23.1.0?package-id=1edb1bfaa84f5a77",
                     "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0"},
                    {"bom-ref": "pkg:pypi/six@1.16.0", "type": "library", "name": "six",
                     "version": "1.16.0", "purl": "pkg:pypi/six@1.16.0"}],
                  "dependencies": [
                    {"ref": "root",
                     "dependsOn": ["pkg:pypi/attrs@23.1.0?package-id=1edb1bfaa84f5a77"]},
                    {"ref": "pkg:pypi/attrs@23.1.0?package-id=1edb1bfaa84f5a77",
                     "dependsOn": ["pkg:pypi/attrs@23.1.0?package-id=1edb1bfaa84f5a77",
                                   "pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16.0"]}]
                }
                """;
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "self-reference.json", model);

        // the bom-ref carries the qualifier, the purl does not, and the id comes from the purl
        Component component = model.getComponent("pkg:pypi/attrs@23.1.0");
        assertNotNull(component);

        // the self edge is not kept
        assertFalse(component.getDependencies().contains(component));
        // and what is left is the other component, once
        assertEquals(Arrays.asList(model.getComponent("pkg:pypi/six@1.16.0")),
                component.getDependencies());
    }

    /**
     * A document that lists one purl twice gets a component and a DuplicatedComponent, and the graph
     * may state an edge from either bom-ref. testDuplicatedComponents pins an edge whose target is the
     * duplicate; this pins one whose source is. The edge is stored on the listing that stated it,
     * which is where a dependency belongs: the document states dependsOn from a bom-ref, so the
     * dependency is a property of the entry, as a license is, and not of the component.
     */
    @Test
    public void testAnEdgeStatedFromASecondEntry() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "lib-a", "type": "library", "name": "commons-lang3",
                     "version": "3.12.0",
                     "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0"},
                    {"bom-ref": "lib-a-again", "type": "library", "name": "commons-lang3",
                     "version": "3.12.0",
                     "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0"},
                    {"bom-ref": "guava", "type": "library", "name": "guava",
                     "version": "32.1.3-jre",
                     "purl": "pkg:maven/com.google.guava/guava@32.1.3-jre"}],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["lib-a", "lib-a-again"]},
                    {"ref": "lib-a-again", "dependsOn": ["pkg:maven/com.google.guava/guava@32.1.3-jre"]}]
                }
                """;
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "edge-from-a-duplicate.json", model);

        Component original = model.getComponent(COMMONS_LANG3);
        assertEquals(1, model.getDuplicatedComponents().size());
        DuplicatedComponent duplicate = original.getDuplicates().get(0);

        assertTrue(original.getDependencies().isEmpty());

        // the edge is on the entry the document stated it from
        Component guava = model.getComponent("pkg:maven/com.google.guava/guava@32.1.3-jre");
        assertEquals(Arrays.asList(guava), duplicate.getDependencies());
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
     * A reference carries a package-id qualifier that the declared component's purl does not. The exact
     * bom-ref lookup misses and References.resolve falls back to the coordinates, so the reference
     * reaches the declared component rather than inventing a placeholder for one the document already
     * has. testAmbiguousReferencesAreNotGuessed is the other half: resolve by coordinates when they are
     * unambiguous, refuse when they are not.
     *
     */
    @Test
    public void testAReferenceWithExtraQualifiers() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [{
                    "bom-ref": "lib", "type": "library", "name": "jsoup", "version": "1.22.1",
                    "purl": "pkg:maven/org.jsoup/jsoup@1.22.1"}],
                  "dependencies": [{
                    "ref": "root",
                    "dependsOn": ["pkg:maven/org.jsoup/jsoup@1.22.1?package-id=1edb1bfaa84f5a77"]}]
                }
                """;
        DomainModel model = new DomainModel();
        Sbom sbom = new SBOMParser().parse(document.getBytes("UTF-8"), "qualified-ref.json", model);

        Component jsoup = model.getComponent("pkg:maven/org.jsoup/jsoup@1.22.1");
        assertNotNull(jsoup);
        assertFalse(jsoup.isPlaceholder(), "the declared component, not a stand-in for it");

        // the edge reached the declared component, by its coordinates
        assertTrue(sbom.getRoot().getDependencies().contains(jsoup));

        // and nothing was invented for the qualified form
        assertEquals(2, model.getComponents().size());
        for (String id : model.getComponents().keySet()) {
            assertFalse(id.contains("package-id"), "a qualified reference became a component: " + id);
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
