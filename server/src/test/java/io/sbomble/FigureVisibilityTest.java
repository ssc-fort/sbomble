package io.sbomble;

import io.sbomble.model.DomainModel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Model components that the figure does not draw, because only one listing of a purl is
 * expanded and the others' edges are never followed. Each document is minimised from a corpus document
 * that loses components this way. lightning.json. The failing cases are rare in the corpus.
 */
public class FigureVisibilityTest {

    private final MermaidGenerator generator = new MermaidGenerator();

    /**
     * Two listings of one purl, one target each. Only one listing is expanded, so the other's target is
     * never drawn.
     */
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

    private String figure(String document, String source) throws Exception {
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes("UTF-8"), source, model);
        return generator.generate(model.getSbom());
    }
}
