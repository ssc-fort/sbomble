/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Index;
import io.sbomble.model.License;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the indexing module.
 *
 * @author jens dietrich
 */
public class IndexerTest {

    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";

    private final Indexer indexer = new Indexer();

    @Test
    public void testIndexComponentsExcludesDuplicates() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Map<String,Component> components = indexer.indexComponents(model);
        assertEquals(4, components.size());
        assertTrue(components.containsKey(COMMONS_LANG3));
        for (Component component : components.values()) {
            assertFalse(component.isDuplicate(), "the index must not contain duplicated components");
        }
        // the duplicate is reachable via the component it duplicates
        assertEquals(1, components.get(COMMONS_LANG3).getDuplicates().size());
    }

    @Test
    public void testIndexDuplicatedComponents() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Map<String,List<DuplicatedComponent>> duplicates = indexer.indexDuplicatedComponents(model);
        assertEquals(1, duplicates.size());
        assertEquals(1, duplicates.get(COMMONS_LANG3).size());
        assertEquals(1, duplicates.get(COMMONS_LANG3).get(0).getDuplicateNumber());
    }

    @Test
    public void testIndexIsKeyedById() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_JSON);
        Map<String,Component> components = indexer.indexComponents(model);
        for (Map.Entry<String,Component> entry : components.entrySet()) {
            assertEquals(entry.getKey(), entry.getValue().getId());
        }
    }

    @Test
    public void testIndexVulnerabilities() throws Exception {
        DomainModel model = TestResources.model(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        Map<String,Vulnerability> vulnerabilities = indexer.indexVulnerabilities(model);
        assertEquals(2, vulnerabilities.size());
        assertNotNull(vulnerabilities.get("CVE-2021-44228"));
        assertNotNull(vulnerabilities.get("GHSA-p6mc-m468-83gg"));
        assertEquals("CVE-2021-44228", vulnerabilities.get("CVE-2021-44228").getId());
    }

    @Test
    public void testIndexLicenses() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Map<String,License> licenses = indexer.indexLicenses(model);
        assertEquals(new TreeSet<>(Arrays.asList("Apache-2.0", "MIT")), new TreeSet<>(licenses.keySet()));
    }

    @Test
    public void testIndexDependents() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Map<String,Set<String>> dependents = indexer.indexDependents(model);
        Set<String> ofMarkupsafe = dependents.get("pkg:pypi/markupsafe@3.0.3");
        assertEquals(new TreeSet<>(Arrays.asList("pkg:pypi/jinja2@3.1.6", "pkg:pypi/werkzeug@3.1.8")),
                new TreeSet<>(ofMarkupsafe));
        // the root of the SBOM has no dependents
        assertFalse(dependents.containsKey("pkg:pypi/flask@2.3.3"));
    }

    @Test
    public void testTraverseVisitsEveryNodeOnce() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        List<Component> visited = indexer.traverse(model);
        // 4 components and 1 duplicate
        assertEquals(5, visited.size());
        assertEquals(5, new java.util.HashSet<>(visited).size());
    }

    @Test
    public void testCompleteIndex() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Index index = indexer.index(model);
        assertEquals(model.getComponents().size(), index.getComponents().size());
        assertEquals(1, index.getDuplicatedComponents().size());
        assertNotNull(index.getComponent(COMMONS_LANG3));
        assertNotNull(index.getLicense("MIT"));
        assertEquals(1, index.getDuplicates(COMMONS_LANG3).size());
        assertTrue(index.getDependents("no-such-id").isEmpty());
    }

    /** Indexing a model without SBOMs must work and produce empty indexes. */
    @Test
    public void testIndexEmptyModel() {
        Index index = indexer.index(new DomainModel());
        assertTrue(index.getComponents().isEmpty());
        assertTrue(index.getVulnerabilities().isEmpty());
        assertTrue(index.getLicenses().isEmpty());
    }
}
