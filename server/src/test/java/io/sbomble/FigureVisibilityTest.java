/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.DomainModel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Components and licenses the figure drew nothing for while only one listing of a purl was expanded, and
 * draws now that every listing is. Each document is minimised from a corpus document that lost them.
 *
 * @author jens dietrich
 */
public class FigureVisibilityTest {

    private final MermaidGenerator generator = new MermaidGenerator();

    /** Two listings of one purl, one target each. Both targets are drawn. */
    @Test
    public void testATargetOfTheListingThatIsNotExpanded() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "attrs-1", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0"},
                    {"bom-ref": "attrs-2", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0"},
                    {"bom-ref": "zope-60", "type": "library", "name": "zope-interface", "version": "6.0",
                     "purl": "pkg:pypi/zope-interface@6.0"},
                    {"bom-ref": "zope-61", "type": "library", "name": "zope-interface", "version": "6.1",
                     "purl": "pkg:pypi/zope-interface@6.1"}],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["attrs-1", "attrs-2"]},
                    {"ref": "attrs-1", "dependsOn": ["zope-60"]},
                    {"ref": "attrs-2", "dependsOn": ["zope-61"]}]
                }
                """;
        String mermaid = figure(document, "two-listings.json");
        assertTrue(mermaid.contains("zope-interface@6.1"), "no node for zope-interface@6.1");
    }

    /**
     * The dropped target has dependencies of its own, so the loss is the subtree as well. From
     * airbyte.json, 21 components of 1,834.
     */
    @Test
    public void testTheSubtreeUnderADroppedTarget() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "anyio-1", "type": "library", "name": "anyio", "version": "3.7.1",
                     "purl": "pkg:pypi/anyio@3.7.1"},
                    {"bom-ref": "anyio-2", "type": "library", "name": "anyio", "version": "3.7.1",
                     "purl": "pkg:pypi/anyio@3.7.1"},
                    {"bom-ref": "sniffio", "type": "library", "name": "sniffio", "version": "1.3.0",
                     "purl": "pkg:pypi/sniffio@1.3.0"},
                    {"bom-ref": "httpcore", "type": "library", "name": "httpcore", "version": "0.17.3",
                     "purl": "pkg:pypi/httpcore@0.17.3"},
                    {"bom-ref": "h11", "type": "library", "name": "h11", "version": "0.14.0",
                     "purl": "pkg:pypi/h11@0.14.0"}],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["anyio-1", "anyio-2"]},
                    {"ref": "anyio-1", "dependsOn": ["sniffio"]},
                    {"ref": "anyio-2", "dependsOn": ["httpcore"]},
                    {"ref": "httpcore", "dependsOn": ["h11"]}]
                }
                """;
        String mermaid = figure(document, "subtree.json");
        assertTrue(mermaid.contains("httpcore@0.17.3"), "no node for httpcore@0.17.3");
        assertTrue(mermaid.contains("h11@0.14.0"), "no node for h11@0.14.0");
    }

    /**
     * The two listings declare different licenses. 938 duplicated listings of the corpus do, and under
     * the old rule the figure drew the first listing's licenses only.
     */
    @Test
    public void testTheLicensesOfTheListingThatIsNotExpanded() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "attrs-1", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0",
                     "licenses": [{"license": {"id": "MIT"}}]},
                    {"bom-ref": "attrs-2", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0",
                     "licenses": [{"license": {"id": "BSD-3-Clause"}}]}],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["attrs-1", "attrs-2"]}]
                }
                """;
        String mermaid = figure(document, "two-licenses.json");
        assertTrue(mermaid.contains("MIT\"])"), "no node for the first listing's license");
        assertTrue(mermaid.contains("BSD-3-Clause\"])"), "no node for the second listing's license");
    }

    /**
     * A listing reached below another listing of the same component. That is not a cycle, so the second
     * listing is expanded and what it depends on is drawn. One corpus document has this shape.
     */
    @Test
    public void testAListingBelowAnotherListingOfTheSameComponent() throws Exception {
        String document = """
                {
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {"component": {
                    "bom-ref": "root", "type": "application", "name": "demo", "version": "1.0"}},
                  "components": [
                    {"bom-ref": "attrs-1", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0"},
                    {"bom-ref": "cattrs", "type": "library", "name": "cattrs", "version": "23.1.2",
                     "purl": "pkg:pypi/cattrs@23.1.2"},
                    {"bom-ref": "attrs-2", "type": "library", "name": "attrs", "version": "23.1.0",
                     "purl": "pkg:pypi/attrs@23.1.0"},
                    {"bom-ref": "pytest", "type": "library", "name": "pytest", "version": "7.4.0",
                     "purl": "pkg:pypi/pytest@7.4.0"}],
                  "dependencies": [
                    {"ref": "root", "dependsOn": ["attrs-1"]},
                    {"ref": "attrs-1", "dependsOn": ["cattrs"]},
                    {"ref": "cattrs", "dependsOn": ["attrs-2"]},
                    {"ref": "attrs-2", "dependsOn": ["pytest"]}]
                }
                """;
        String mermaid = figure(document, "listing-below-listing.json");
        assertTrue(mermaid.contains("pytest@7.4.0"), "no node for pytest@7.4.0");
    }

    private String figure(String document, String source) throws Exception {
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), source, model);
        return generator.generate(model.getSbom());
    }
}
