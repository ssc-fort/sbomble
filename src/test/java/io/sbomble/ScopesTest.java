/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Scopes;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the rules that decide which components are test dependencies: what the document records, the
 * lookup list of test frameworks, and what can only be reached through those.
 *
 * @author jens dietrich
 */
public class ScopesTest {

    // ---------------------------------------------------------------- rule 2: the test frameworks

    @Test
    public void testTheFrameworksOfEveryEcosystemAreRecognised() {
        assertTrue(Scopes.isTestFramework("pkg:maven/junit/junit@4.13.2"));
        assertTrue(Scopes.isTestFramework("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.6.2"));
        assertTrue(Scopes.isTestFramework("pkg:maven/org.mockito/mockito-core@5.14.2?type=jar"));
        assertTrue(Scopes.isTestFramework("pkg:maven/org.assertj/assertj-core@3.26.3"));
        assertTrue(Scopes.isTestFramework("pkg:npm/jest@29.7.0"));
        assertTrue(Scopes.isTestFramework("pkg:npm/%40testing-library/react@16.0.1"));
        assertTrue(Scopes.isTestFramework("pkg:npm/@playwright/test@1.47.0"));
        assertTrue(Scopes.isTestFramework("pkg:pypi/pytest@8.3.3"));
        assertTrue(Scopes.isTestFramework("pkg:pypi/pytest-cov@5.0.0"));
        assertTrue(Scopes.isTestFramework("pkg:golang/github.com/stretchr/testify@v1.9.0"));
        assertTrue(Scopes.isTestFramework("cpe:2.3:a:junit:junit:4.13.2:*:*:*:*:*:*:*"));
    }

    /** What ships is not a test dependency, however common it is. */
    @Test
    public void testComponentsThatAreNotTestFrameworks() {
        assertFalse(Scopes.isTestFramework("pkg:maven/com.google.code.gson/gson@2.13.2?type=jar"));
        assertFalse(Scopes.isTestFramework("pkg:maven/org.apache.commons/commons-lang3@3.12.0"));
        assertFalse(Scopes.isTestFramework("pkg:npm/lodash@4.17.21"));
        assertFalse(Scopes.isTestFramework("pkg:npm/latest-version@7.0.0"));
        assertFalse(Scopes.isTestFramework("pkg:pypi/flask@2.3.3"));
        assertFalse(Scopes.isTestFramework("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"));
        assertFalse(Scopes.isTestFramework("pseudoid:component:some-jar@1.0"));
        assertFalse(Scopes.isTestFramework(""));
        assertFalse(Scopes.isTestFramework(null));
    }

    /** The lookup list is master data: it is read from its resource, and every line of it is a pattern. */
    @Test
    public void testTheLookupListIsRead() {
        assertTrue(Scopes.getTestFrameworkPatterns().size() > 40,
                Scopes.getTestFrameworkPatterns().size() + " patterns were read from "
                        + Scopes.TEST_FRAMEWORKS);
        assertNotNull(Scopes.class.getResourceAsStream(Scopes.TEST_FRAMEWORKS));
    }

    // ---------------------------------------------------------------- rule 1: what the document records

    /** A CycloneDX document records the scope of a dependency as a property of the component. */
    @Test
    public void testTheTestScopeRecordedByACycloneDXDocument() throws Exception {
        DomainModel model = cycloneDX(
            component("pkg:maven/com.example/library@1.0", "library", null),
            component("pkg:maven/com.example/fixtures@1.0", "fixtures",
                    "\"properties\":[{\"name\":\"cdx:maven:package:scope\",\"value\":\"test\"}]"));
        // the scope is recorded for the second one, and it names no test framework
        assertFalse(model.getComponent("pkg:maven/com.example/library@1.0").isTest());
        assertTrue(model.getComponent("pkg:maven/com.example/fixtures@1.0").isTest());
        assertFalse(Scopes.isTestFramework("pkg:maven/com.example/fixtures@1.0"));
    }

    /** An SPDX document records it as a relationship. */
    @Test
    public void testTheTestScopeRecordedByAnSpdxDocument() throws Exception {
        DomainModel model = spdx("TEST_DEPENDENCY_OF");
        assertTrue(model.getComponent("pkg:maven/com.example/fixtures@1.0").isTest());
        assertFalse(model.getComponent("pkg:maven/com.example/library@1.0").isTest());
        // a package that is depended on the ordinary way is not
        assertFalse(spdx("DEPENDENCY_OF").getComponent("pkg:maven/com.example/fixtures@1.0").isTest());
    }

    // ---------------------------------------------------------------- rule 3: what only tests reach

    /**
     * A component that can only be reached through a test dependency is one as well -- and a component
     * that something else uses too is not, however far down it sits.
     */
    @Test
    public void testWhatCanOnlyBeReachedThroughATestDependency() throws Exception {
        DomainModel model = cycloneDX(
            "\"dependencies\":[{\"ref\":\"pkg:maven/com.example/demo@1.0\","
                + "\"dependsOn\":[\"pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3\","
                + "\"pkg:maven/com.example/library@1.0\"]},"
                + "{\"ref\":\"pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3\","
                + "\"dependsOn\":[\"pkg:maven/org.opentest4j/opentest4j@1.3.0\","
                + "\"pkg:maven/com.example/shared@1.0\"]},"
                + "{\"ref\":\"pkg:maven/com.example/library@1.0\","
                + "\"dependsOn\":[\"pkg:maven/com.example/shared@1.0\"]}]",
            component("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3", "junit-jupiter-api", null),
            component("pkg:maven/org.opentest4j/opentest4j@1.3.0", "opentest4j", null),
            component("pkg:maven/com.example/library@1.0", "library", null),
            component("pkg:maven/com.example/shared@1.0", "shared", null));

        assertTrue(model.getComponent("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3").isTest(),
                "junit is a test framework");
        assertTrue(model.getComponent("pkg:maven/org.opentest4j/opentest4j@1.3.0").isTest(),
                "opentest4j is only reachable through junit");
        assertFalse(model.getComponent("pkg:maven/com.example/library@1.0").isTest());
        assertFalse(model.getComponent("pkg:maven/com.example/shared@1.0").isTest(),
                "shared is also reachable through the library, which is not a test dependency");
        assertFalse(model.getSbom().getRoot().isTest(), "the program itself is not a test dependency");
    }

    // ---------------------------------------------------------------- rule 4: duplicates

    /** A duplicate is the same component listed twice, and answers for that component. */
    @Test
    public void testADuplicateAnswersForTheComponentItDuplicates() throws Exception {
        DomainModel model = cycloneDX(
            "\"dependencies\":[{\"ref\":\"pkg:maven/com.example/demo@1.0\","
                + "\"dependsOn\":[\"pkg:maven/com.example/library@1.0\"]}]",
            component("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3", "junit-jupiter-api", null),
            component("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3", "junit-jupiter-api", null),
            component("pkg:maven/com.example/library@1.0", "library", null));
        Component junit = model.getComponent("pkg:maven/org.junit.jupiter/junit-jupiter-api@5.11.3");
        assertEquals(1, junit.getDuplicates().size());
        assertTrue(junit.isTest());
        assertTrue(junit.getDuplicates().get(0).isTest(), "the duplicate answers for the component");

        Component library = model.getComponent("pkg:maven/com.example/library@1.0");
        assertFalse(library.isTest());
        // and it keeps answering for it when the flag changes
        library.setTest(true);
        assertTrue(library.isTest());
    }

    // ---------------------------------------------------------------- the documents

    /**
     * Neither daleq nor yamf records a scope -- cdxgen and trivy do not know about maven scopes -- so
     * every test dependency in them is found by the lookup list and by what only those reach.
     */
    @Test
    public void testTheTestDependenciesOfTheRealDocuments() throws Exception {
        assertEquals(new TreeSet<>(Arrays.asList(
                "pkg:maven/org.apiguardian/apiguardian-api@1.1.2?type=jar",
                "pkg:maven/org.junit.jupiter/junit-jupiter-api@6.0.3?type=jar",
                "pkg:maven/org.junit.jupiter/junit-jupiter-engine@6.0.3?type=jar",
                "pkg:maven/org.junit.jupiter/junit-jupiter-params@6.0.3?type=jar",
                "pkg:maven/org.junit.jupiter/junit-jupiter@6.0.3?type=jar",
                "pkg:maven/org.junit.platform/junit-platform-commons@6.0.3?type=jar",
                "pkg:maven/org.junit.platform/junit-platform-engine@6.0.3?type=jar",
                "pkg:maven/org.opentest4j/opentest4j@1.3.0?type=jar")),
                testComponentsOf(TestResources.DALEQ_CYCLONEDX_JSON));

        // yamf-acceptancetests is NOT among them: the lookup list names test frameworks, and nothing in
        // the document says what that module is for -- only its name suggests it
        assertEquals(new TreeSet<>(Arrays.asList(
                "pkg:maven/org.apiguardian/apiguardian-api@1.1.0",
                "pkg:maven/org.junit.jupiter/junit-jupiter-api@5.6.2",
                "pkg:maven/org.junit.jupiter/junit-jupiter-engine@5.6.2",
                "pkg:maven/org.junit.platform/junit-platform-commons@1.6.2",
                "pkg:maven/org.junit.platform/junit-platform-engine@1.6.2",
                "pkg:maven/org.junit.platform/junit-platform-launcher@1.6.2",
                "pkg:maven/org.opentest4j/opentest4j@1.2.0")),
                testComponentsOf(TestResources.YAMF_CYCLONEDX_JSON));
    }

    /** A document that has no test dependencies gets none: the rules do not invent them. */
    @Test
    public void testDocumentsWithoutTestDependencies() throws Exception {
        for (String document : Arrays.asList(TestResources.FLASK_CYCLONEDX_JSON,
                TestResources.FLASK_SPDX_JSON, TestResources.DEMO_APP_CYCLONEDX_JSON,
                TestResources.DUPLICATES_CYCLONEDX_JSON, TestResources.DUPLICATES_SPDX_JSON,
                TestResources.VULNERABILITIES_CYCLONEDX_JSON)) {
            assertEquals(new TreeSet<String>(), testComponentsOf(document), document);
        }
    }

    // ---------------------------------------------------------------- helpers

    private TreeSet<String> testComponentsOf(String document) throws Exception {
        DomainModel model = TestResources.model(document);
        TreeSet<String> test = new TreeSet<>();
        for (Component component : model.getComponents().values()) {
            if (component.isTest()) {
                test.add(component.getId());
            }
        }
        return test;
    }

    /** A component of a CycloneDX document, with the given fields added to it. */
    private String component(String purl, String name, String fields) {
        return "{\"type\":\"library\",\"bom-ref\":\"" + purl + "\",\"name\":\"" + name
             + "\",\"version\":\"1.0\",\"purl\":\"" + purl + "\""
             + (fields == null ? "" : "," + fields) + "}";
    }

    /** A CycloneDX document with the given components, and optionally a dependency section. */
    private DomainModel cycloneDX(String... parts) throws Exception {
        List<String> components = new ArrayList<>(Arrays.asList(parts));
        String dependencies = "";
        if (!components.isEmpty() && components.get(0).startsWith("\"dependencies\"")) {
            dependencies = "," + components.remove(0);
        }
        String document = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
                + "\"metadata\":{\"component\":{\"type\":\"application\",\"bom-ref\":"
                + "\"pkg:maven/com.example/demo@1.0\",\"name\":\"demo\",\"version\":\"1.0\","
                + "\"purl\":\"pkg:maven/com.example/demo@1.0\"}},"
                + "\"components\":[" + String.join(",", components) + "]" + dependencies + "}";
        return parse(document, "inline.cdx.json");
    }

    /** An SPDX document where the fixtures package is related to the library by the given relationship. */
    private DomainModel spdx(String relationship) throws Exception {
        String document = "{\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\","
                + "\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"demo\","
                + "\"documentNamespace\":\"https://example.org/demo\","
                + "\"creationInfo\":{\"created\":\"2026-01-15T09:00:00Z\",\"creators\":[\"Tool: sbomble\"]},"
                + "\"packages\":["
                + spdxPackage("Demo", "demo", "pkg:maven/com.example/demo@1.0") + ","
                + spdxPackage("Library", "library", "pkg:maven/com.example/library@1.0") + ","
                + spdxPackage("Fixtures", "fixtures", "pkg:maven/com.example/fixtures@1.0") + "],"
                + "\"relationships\":["
                + "{\"spdxElementId\":\"SPDXRef-DOCUMENT\",\"relatedSpdxElement\":\"SPDXRef-Demo\","
                + "\"relationshipType\":\"DESCRIBES\"},"
                + "{\"spdxElementId\":\"SPDXRef-Demo\",\"relatedSpdxElement\":\"SPDXRef-Library\","
                + "\"relationshipType\":\"DEPENDS_ON\"},"
                + "{\"spdxElementId\":\"SPDXRef-Fixtures\",\"relatedSpdxElement\":\"SPDXRef-Demo\","
                + "\"relationshipType\":\"" + relationship + "\"}]}";
        return parse(document, "inline.spdx.json");
    }

    private String spdxPackage(String spdxId, String name, String purl) {
        return "{\"SPDXID\":\"SPDXRef-" + spdxId + "\",\"name\":\"" + name + "\",\"versionInfo\":\"1.0\","
             + "\"downloadLocation\":\"NOASSERTION\",\"filesAnalyzed\":false,"
             + "\"externalRefs\":[{\"referenceCategory\":\"PACKAGE-MANAGER\",\"referenceType\":\"purl\","
             + "\"referenceLocator\":\"" + purl + "\"}]}";
    }

    private DomainModel parse(String document, String name) throws Exception {
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes(StandardCharsets.UTF_8), name, model);
        return model;
    }
}
