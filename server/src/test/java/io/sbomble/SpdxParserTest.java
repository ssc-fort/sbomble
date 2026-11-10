/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.Dependency;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.License;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for importing recent SPDX documents (SPDX 2.3, JSON serialisation).
 *
 * @author jens dietrich
 */
public class SpdxParserTest {

    private static final String FLASK = "pkg:pypi/flask@2.3.3";
    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    @Test
    public void testImportGeneratedSbom() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Sbom sbom = model.getSbom();
        assertEquals("SPDX", sbom.getFormat());
        assertEquals("SPDX-2.3", sbom.getSpecVersion());
        // the id of an SPDX document is its document namespace
        assertTrue(sbom.getId().startsWith("http://spdx.org/spdxdocs/Python-flask-"));
        assertEquals("Python-flask", sbom.getMetadata().get("name"));
        assertEquals(7, model.getComponents().size());
        assertEquals(0, model.getDuplicatedComponents().size());
    }

    /** The root is the package the document DESCRIBES. */
    @Test
    public void testRootIsTheDescribedPackage() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Component root = model.getSbom().getRoot();
        assertNotNull(root);
        assertEquals(FLASK, root.getId());
        assertEquals("flask", root.getName());
        assertEquals("2.3.3", root.getVersion());
    }

    @Test
    public void testDependsOnRelationships() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Component flask = model.getComponent(FLASK);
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
        // markupsafe is a dependency of both jinja2 and werkzeug
        Component jinja2 = model.getComponent("pkg:pypi/jinja2@3.1.6");
        Component werkzeug = model.getComponent("pkg:pypi/werkzeug@3.1.8");
        Component markupsafe = model.getComponent("pkg:pypi/markupsafe@3.0.3");
        assertTrue(jinja2.getDependencies().contains(markupsafe));
        assertTrue(werkzeug.getDependencies().contains(markupsafe));
    }

    @Test
    public void testPackagePropertiesAreRetained() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Component flask = model.getComponent(FLASK);
        assertEquals("SPDXRef-1-flask", flask.getStringProperty("SPDXID"));
        assertEquals("2.3.3", flask.getStringProperty("versionInfo"));
        assertEquals(FLASK, flask.getStringProperty("purl"));
        assertNotNull(flask.getProperty("externalRefs"));
    }

    /**
     * The license fields of a package become the licenses relationship, they are not also properties of
     * the component -- what is known about a license belongs to the license node.
     */
    @Test
    public void testLicenseFieldsAreNotComponentProperties() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component log4j = model.getComponent(LOG4J);
        assertFalse(log4j.getLicenses().isEmpty());
        assertNull(log4j.getProperty("licenseConcluded"));
        assertNull(log4j.getProperty("licenseDeclared"));
        // also for the packages the document lists a second time
        Component lang3 = model.getComponent(COMMONS_LANG3);
        assertNull(lang3.getDuplicates().get(0).getProperty("licenseDeclared"));
    }

    /**
     * An external reference a vulnerability was recovered from becomes a property of the vulnerability,
     * and is no longer a property of the component. References of other kinds stay with the component.
     */
    @Test
    public void testTheReferenceAVulnerabilityWasRecoveredFromMovesToTheVulnerability() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component log4j = model.getComponent(LOG4J);
        List<?> externalRefs = (List<?>) log4j.getProperty("externalRefs");
        assertEquals(1, externalRefs.size(), "only the package manager reference is left: " + externalRefs);
        assertTrue(String.valueOf(externalRefs.get(0)).contains("purl"));

        Vulnerability log4Shell = model.getVulnerability("CVE-2021-44228");
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                log4Shell.getStringProperty("source"));
        assertEquals("advisory", log4Shell.getStringProperty("referenceType"));
    }

    @Test
    public void testDuplicatedPackages() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        // demo, commons-lang3, log4j-core and legacy-utils, the second commons-lang3 entry is a duplicate
        assertEquals(4, model.getComponents().size());
        assertEquals(1, model.getDuplicatedComponents().size());

        Component lang3 = model.getComponent(COMMONS_LANG3);
        DuplicatedComponent duplicate = lang3.getDuplicates().get(0);
        assertEquals(1, duplicate.getDuplicateNumber());
        assertEquals(2, duplicate.getDuplicateCount());
        assertEquals("SPDXRef-Package-lang3-again", duplicate.getStringProperty("SPDXID"));
        assertEquals("SPDXRef-Package-lang3", lang3.getStringProperty("SPDXID"));
    }

    /**
     * An SPDXID identifies an element within its document, so two packages carrying the same one is
     * invalid. The reference implementations reject such a document; sbomble accepts it. Both packages
     * are imported, because their purls differ and the id of a component comes from the purl, but
     * componentsBySpdxId is a plain map, so the second package wins the id and any relationship naming
     * it as its target binds to the second. The first is reachable only through attachOrphans.
     */
    @Test
    public void testTwoPackagesWithOneSpdxId() throws Exception {
        // first and second are two packages under one SPDXID, with different purls
        String document = """
                {
                  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "duplicate-id",
                  "documentNamespace": "http://example.org/duplicate-id",
                  "creationInfo": {
                    "created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
                  "packages": [
                    {"SPDXID": "SPDXRef-root", "name": "root", "versionInfo": "1.0",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                       "referenceType": "purl", "referenceLocator": "pkg:pypi/root@1.0"}]},
                    {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                       "referenceType": "purl", "referenceLocator": "pkg:pypi/app@1.0"}]},
                    {"SPDXID": "SPDXRef-dup", "name": "first", "versionInfo": "1.0",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                       "referenceType": "purl", "referenceLocator": "pkg:pypi/first@1.0"}]},
                    {"SPDXID": "SPDXRef-dup", "name": "second", "versionInfo": "2.0",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                       "referenceType": "purl", "referenceLocator": "pkg:pypi/second@2.0"}]}],
                  "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                     "relatedSpdxElement": "SPDXRef-root"},
                    {"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": "SPDXRef-app"},
                    {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": "SPDXRef-dup"}]
                }
                """;
        DomainModel model = new DomainModel();
        Sbom sbom = new SBOMParser().parse(document.getBytes("UTF-8"), "duplicate-id.json", model);

        // the document is accepted, and both packages are imported
        Component first = model.getComponent("pkg:pypi/first@1.0");
        Component second = model.getComponent("pkg:pypi/second@2.0");
        assertNotNull(first);
        assertNotNull(second);
        assertEquals(4, model.getComponents().size());
        // they are not duplicates of each other, the purls differ
        assertEquals(0, model.getDuplicatedComponents().size());

        // the second package wins the SPDXID, so the stated edge reaches it and not the first
        Component app = model.getComponent("pkg:pypi/app@1.0");
        assertTrue(app.getDependencies().contains(second));
        assertFalse(app.getDependencies().contains(first));

        // the first is named by nothing the document states, so attachOrphans hangs it on the root
        assertTrue(sbom.getRoot().getDependencies().contains(first));
    }

    /**
     * SPDX gives a package two license fields: licenseDeclared is what the package says about itself,
     * licenseConcluded is what the tool concluded after looking at the files, and they can disagree.
     * Both are read, into the one set of licenses a component has, and importPackage skips them when it
     * copies the package's fields into properties -- so the model keeps both licenses and not which
     * field either came from.
     *
     * <p>Synthetic.
     */
    @Test
    public void testConcludedAndDeclaredTogether() throws Exception {
        String document = """
                {
                  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "both",
                  "documentNamespace": "http://example.org/both",
                  "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
                  "packages": [{
                    "SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0",
                    "licenseDeclared": "Apache-2.0",
                    "licenseConcluded": "GPL-3.0-only",
                    "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                      "referenceType": "purl", "referenceLocator": "pkg:pypi/app@1.0"}]}],
                  "relationships": [{
                    "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-app"}]
                }
                """;
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "both-licenses.json", model);

        // both are kept
        assertEquals(new TreeSet<>(Arrays.asList("Apache-2.0", "GPL-3.0-only")),
                new TreeSet<>(model.getLicenses().keySet()));
        Component app = model.getComponent("pkg:pypi/app@1.0");
        assertEquals(2, app.getLicenses().size());

        // but not apart: the component has one set of licenses, and neither raw field is a property
        assertNull(app.getStringProperty("licenseDeclared"));
        assertNull(app.getStringProperty("licenseConcluded"));
        for (License license : app.getLicenses()) {
            assertTrue(license.getProperties().isEmpty(),
                    "nothing records which field this license came from");
        }
    }

    /** DEPENDENCY_OF is the inverse of DEPENDS_ON. */
    @Test
    public void testInverseRelationship() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component log4j = model.getComponent(LOG4J);
        DuplicatedComponent duplicate = model.getComponent(COMMONS_LANG3).getDuplicates().get(0);
        assertTrue(log4j.getDependencies().contains(duplicate));
    }

    /** Each edge carries the stated kind, and an inverse relationship carries the forward name. */
    @Test
    public void testEdgesCarryTheStatedKind() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component demo = model.getComponent("pkg:maven/io.github.jensdietrich/sbomble-spdx-demo@1.0.0");
        assertEquals(3, demo.getDependencyEdges().size());
        for (Dependency edge : demo.getDependencyEdges()) {
            assertEquals(Dependency.DEPENDS_ON, edge.type(), edge.target().getId());
        }

        // the document states lang3-again as a DEPENDENCY_OF log4j, so the edge runs from log4j
        Component log4j = model.getComponent(LOG4J);
        DuplicatedComponent duplicate = model.getComponent(COMMONS_LANG3).getDuplicates().get(0);
        List<Dependency> edges = log4j.getDependencyEdges();
        assertEquals(1, edges.size());
        assertEquals(duplicate, edges.get(0).target());
        assertEquals(Dependency.DEPENDS_ON, edges.get(0).type());
    }

    /** An optional component is contained, an optional dependency is depended on. */
    @Test
    public void testOptionalContainmentKeepsItsOwnKind() throws Exception {
        String document = """
                {
                  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "optional",
                  "documentNamespace": "http://example.org/optional",
                  "packages": [
                    {
                      "SPDXID": "SPDXRef-demo", "name": "demo", "versionInfo": "1.0",
                      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                        "referenceLocator": "pkg:maven/g/demo@1.0"}]
                    },
                    {
                      "SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0",
                      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                        "referenceLocator": "pkg:maven/g/a@1.0"}]
                    },
                    {
                      "SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "1.0",
                      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                        "referenceLocator": "pkg:maven/g/b@1.0"}]
                    }
                  ],
                  "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-demo",
                     "relationshipType": "DESCRIBES"},
                    {"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-demo",
                     "relationshipType": "OPTIONAL_COMPONENT_OF"},
                    {"spdxElementId": "SPDXRef-b", "relatedSpdxElement": "SPDXRef-demo",
                     "relationshipType": "OPTIONAL_DEPENDENCY_OF"}
                  ]
                }
                """;
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), "optional.json", model);

        Component demo = model.getComponent("pkg:maven/g/demo@1.0");
        assertEquals(Dependency.OPTIONAL_CONTAINS, kindOf(demo, "pkg:maven/g/a@1.0"));
        assertEquals(Dependency.OPTIONAL, kindOf(demo, "pkg:maven/g/b@1.0"));
    }

    private String kindOf(Component component, String target) {
        for (Dependency edge : component.getDependencyEdges()) {
            if (target.equals(edge.target().getId())) {
                return edge.type();
            }
        }
        return null;
    }

    @Test
    public void testLicenses() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component lang3 = model.getComponent(COMMONS_LANG3);
        assertEquals(1, lang3.getLicenses().size());
        assertEquals("Apache-2.0", lang3.getLicenses().iterator().next().getId());

        // a LicenseRef is resolved to the name declared in hasExtractedLicensingInfos
        License custom = model.getLicense("Sbomble Custom License");
        assertNotNull(custom);
        assertEquals("LicenseRef-sbomble-custom", custom.getStringProperty("licenseRef"));
        Component legacy = model.getComponent("pseudoid:component:legacy-utils@0.9");
        assertNotNull(legacy);
        assertTrue(legacy.getLicenses().contains(custom));
    }

    /** SPDX 2.x has no vulnerability model, vulnerabilities are recovered from SECURITY references. */
    @Test
    public void testVulnerabilityRecoveredFromExternalReference() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Vulnerability log4Shell = model.getVulnerability("CVE-2021-44228");
        assertNotNull(log4Shell);
        Component log4j = model.getComponent(LOG4J);
        assertTrue(log4j.getVulnerabilities().contains(log4Shell));
        // a CPE reference in the SECURITY category is not a vulnerability
        assertEquals(1, model.getVulnerabilities().size());
    }
}
