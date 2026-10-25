/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.License;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Disabled;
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

    /** DEPENDENCY_OF is the inverse of DEPENDS_ON. */
    @Test
    public void testInverseRelationship() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_SPDX_JSON);
        Component log4j = model.getComponent(LOG4J);
        DuplicatedComponent duplicate = model.getComponent(COMMONS_LANG3).getDuplicates().get(0);
        assertTrue(log4j.getDependencies().contains(duplicate));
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

    /** in spdx, CONTAINS and in cdx, nested components is containment, not a dependency */
    @Test
    @Disabled("the model has no containment relationship, CONTAINS and component nesting is read as a dependency")
    public void testContainmentBetweenTwoPackages() {
       
    }

    /** An spdx document can DESCRIBE several elements */
    @Test
    @Disabled("an sbom holds one root, the further described elements are dropped")
    public void testSeveralDescribedElements() {
        // two DESCRIBES relationships, minimized from spdx#ort#cuda-samples.json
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
