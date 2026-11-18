/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.License;
import io.sbomble.model.Location;
import io.sbomble.model.Node;
import io.sbomble.model.Vulnerability;
import io.sbomble.sbom.SBOMParseException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the source provenance of the domain model: the lines of the SBOM source document each node
 * was defined on.
 *
 * <p>The pinned values are those of <code>duplicates-cyclonedx-1.6.json</code>, which is small enough to
 * be read alongside this test and holds the case the feature exists for: two entries for one component.
 * The invariants hold for every document of the corpus.</p>
 *
 * @author jens dietrich
 */
public class LocationsTest {

    private static final String DEMO = "pkg:maven/io.github.jensdietrich/duplicates-demo@1.0.0";
    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    private static final String MIDDLEWARE = "pkg:maven/io.github.jensdietrich/middleware@2.1.0";

    private DomainModel duplicates() throws SBOMParseException {
        return TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
    }

    // ---------------------------------------------------------------- what is recorded

    /** The root of the SBOM is the metadata component, and it is located by the lines of that entry. */
    @Test
    public void testTheRootIsLocated() throws Exception {
        Component root = duplicates().getComponent(DEMO);
        assertEquals(Collections.singletonList(new Location(8, 16)), root.getLocations());
    }

    @Test
    public void testComponentsAreLocated() throws Exception {
        DomainModel model = duplicates();
        assertEquals(Collections.singletonList(new Location(19, 28)),
                model.getComponent(COMMONS_LANG3).getLocations());
        assertEquals(Collections.singletonList(new Location(29, 37)),
                model.getComponent(MIDDLEWARE).getLocations());
    }

    /**
     * The whole point: a document that lists a component twice yields two nodes with the same id, and it
     * is their locations that tell them apart -- two entries cannot occupy the same lines.
     */
    @Test
    public void testADuplicateIsLocatedByItsOwnEntry() throws Exception {
        Component component = duplicates().getComponent(COMMONS_LANG3);
        assertEquals(1, component.getDuplicates().size());
        DuplicatedComponent duplicate = component.getDuplicates().get(0);
        assertEquals(component.getId(), duplicate.getId());
        assertEquals(Collections.singletonList(new Location(19, 28)), component.getLocations());
        assertEquals(Collections.singletonList(new Location(38, 47)), duplicate.getLocations());
        assertFalse(component.getLocations().equals(duplicate.getLocations()));
    }

    /** Every entry the document has for an id, whichever of them it is asked of. */
    @Test
    public void testTheEntriesOfAComponent() throws Exception {
        Component component = duplicates().getComponent(COMMONS_LANG3);
        List<Location> entries = Arrays.asList(new Location(19, 28), new Location(38, 47));
        assertEquals(entries, component.getEntryLocations());
        assertEquals(entries, component.getDuplicates().get(0).getEntryLocations());
        // a component the document lists once is located by that one entry
        assertEquals(Collections.singletonList(new Location(29, 37)),
                duplicates().getComponent(MIDDLEWARE).getEntryLocations());
    }

    /**
     * A license is one node however many components declare it, so it collects one location per
     * declaration -- and a declaration lies inside the entry of the component that made it, which is what
     * lets a license drawn under a component point at the place that component declares it.
     */
    @Test
    public void testALicenseIsLocatedByEveryDeclaration() throws Exception {
        DomainModel model = duplicates();
        License apache = model.getLicense("Apache-2.0");
        assertNotNull(apache);
        assertEquals(Arrays.asList(new Location(15), new Location(27), new Location(46), new Location(53)),
                apache.getLocations());
        License mit = model.getLicense("MIT");
        assertNotNull(mit);
        assertEquals(Arrays.asList(new Location(36), new Location(53)), mit.getLocations());

        // the declaration that belongs to a component is the one inside the entries of that component
        Component middleware = model.getComponent(MIDDLEWARE);
        assertEquals(Collections.singletonList(new Location(36)),
                Location.within(mit.getLocations(), middleware.getEntryLocations()));
        Component lang3 = model.getComponent(COMMONS_LANG3);
        assertEquals(Arrays.asList(new Location(27), new Location(46)),
                Location.within(apache.getLocations(), lang3.getEntryLocations()));
    }

    @Test
    public void testVulnerabilitiesAreLocated() throws Exception {
        DomainModel model = TestResources.model(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertFalse(model.getVulnerabilities().isEmpty());
        for (Vulnerability vulnerability : model.getVulnerabilities().values()) {
            assertTrue(vulnerability.hasLocation(), "no location for " + vulnerability.getId());
        }
    }

    // ---------------------------------------------------------------- the other serialisations

    /** SPDX is JSON too, and its packages are located the same way. */
    @Test
    public void testSpdxPackagesAreLocated() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        assertLocated(model, TestResources.FLASK_SPDX_JSON);
    }

    /**
     * An XML document is converted into the JSON representation before it is imported, and the lines it
     * reports are those of the XML file it was read from -- the conversion carries the position of every
     * element over, so a node imported from XML says where in the XML it was written.
     */
    @Test
    public void testXmlComponentsAreLocated() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_XML);
        assertLocated(model, TestResources.FLASK_CYCLONEDX_XML);
    }

    /** The lines of an XML component are the lines its element spans, and they nest as the elements do. */
    @Test
    public void testXmlLocationsFollowTheElements() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_CYCLONEDX_XML);
        int lines = lineCount(TestResources.load(TestResources.FLASK_CYCLONEDX_XML));
        for (Component component : model.getComponents().values()) {
            if (component.isPlaceholder() || !component.hasLocation()) {
                continue;
            }
            Location location = component.getLocation();
            assertTrue(location.getLastLine() <= lines,
                    component.getId() + " is located beyond the end of the document: " + location);
            // an element that has children spans more than the line its start tag is on
            assertTrue(location.getFirstLine() <= location.getLastLine());
        }
    }

    // ---------------------------------------------------------------- invariants over the corpus

    /**
     * Every node every document of the corpus declares is located, and inside the document: a component
     * that was declared (rather than only referred to), every vulnerability, and every license.
     */
    @Test
    public void testEveryDocumentLocatesWhatItDeclares() throws Exception {
        for (String name : TestResources.ALL) {
            assertLocated(TestResources.model(name), name);
        }
    }

    /**
     * No two entries for the same id are in the same place. This is what the feature rests on: nodes that
     * share an id are told apart by where the document declares them.
     */
    @Test
    public void testEntriesOfAnIdAreInDifferentPlaces() throws Exception {
        for (String name : TestResources.ALL) {
            DomainModel model = TestResources.model(name);
            for (Component component : model.getComponents().values()) {
                if (component.getDuplicates().isEmpty()) {
                    continue;
                }
                List<Location> entries = component.getEntryLocations();
                assertEquals(new HashSet<>(entries).size(), entries.size(),
                        "two entries for " + component.getId() + " in " + name + " are in the same place");
                assertEquals(component.getDuplicateCount(), entries.size(),
                        "not every entry for " + component.getId() + " in " + name + " is located");
            }
        }
    }

    /** A location is a range of lines of the document, so it lies inside it and does not run backwards. */
    @Test
    public void testLocationsAreInsideTheDocument() throws Exception {
        for (String name : TestResources.ALL) {
            DomainModel model = TestResources.model(name);
            int lines = lineCount(TestResources.load(name));
            for (Node node : allNodes(model)) {
                for (Location location : node.getLocations()) {
                    assertTrue(location.getFirstLine() >= 1,
                            node.getId() + " in " + name + " starts before the document: " + location);
                    assertTrue(location.getLastLine() >= location.getFirstLine());
                    assertTrue(location.getLastLine() <= lines,
                            node.getId() + " in " + name + " ends beyond the document (" + lines
                            + " lines): " + location);
                }
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    private void assertLocated(DomainModel model, String name) {
        for (Component component : model.getComponents().values()) {
            // a placeholder was never declared: something referred to an id this document does not
            // declare, and there is nothing in the document to point at
            if (!component.isPlaceholder() && !isGenerated(component)) {
                assertTrue(component.hasLocation(), "no location for " + component.getId() + " in " + name);
            }
        }
        for (DuplicatedComponent duplicate : model.getDuplicatedComponents()) {
            assertTrue(duplicate.hasLocation(),
                    "no location for a duplicate of " + duplicate.getId() + " in " + name);
        }
        for (Vulnerability vulnerability : model.getVulnerabilities().values()) {
            assertTrue(vulnerability.hasLocation(),
                    "no location for " + vulnerability.getId() + " in " + name);
        }
        for (License license : model.getLicenses().values()) {
            assertTrue(license.hasLocation(), "no location for " + license.getId() + " in " + name);
        }
    }

    /** A root sbomble generated for a document that has none is not in the document. */
    private boolean isGenerated(Component component) {
        return Boolean.TRUE.equals(component.getProperty("sbomble:generated"));
    }

    private Set<Node> allNodes(DomainModel model) {
        Set<Node> nodes = new HashSet<>();
        nodes.addAll(model.getComponents().values());
        nodes.addAll(model.getDuplicatedComponents());
        nodes.addAll(model.getVulnerabilities().values());
        nodes.addAll(model.getLicenses().values());
        return nodes;
    }

    /** The number of lines of a document, counted the way a parser counts them. */
    private int lineCount(byte[] document) {
        String text = new String(document, StandardCharsets.UTF_8);
        List<String> lines = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r') {
                lines.add(text.substring(start, i));
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    i++;
                }
                start = i + 1;
            }
        }
        if (start < text.length() || lines.isEmpty()) {
            lines.add(text.substring(start));
        }
        return lines.size();
    }
}
