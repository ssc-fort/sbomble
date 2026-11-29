/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the copy of an SBOM an analysis is given: it has what the original has, it shares nothing with
 * it, and its own setters throw.
 */
public class SbomCopyTest {

    private Sbom sbom;
    private Component root;
    private Component library;
    private Component shared;
    private DuplicatedComponent duplicate;
    private License mit;
    private Vulnerability cve;

    /**
     * root -> library (RUNTIME), root -> shared, root -> a duplicate of shared, library -> shared, and
     * shared -> library (a cycle). library and the duplicate have a license, library a vulnerability.
     */
    @BeforeEach
    public void setUp() {
        sbom = new Sbom("urn:uuid:1", "CycloneDX", "1.6", "test.json");
        sbom.setProperty(Sbom.SHA256, "abc");
        Map<String,Object> tool = new LinkedHashMap<>();
        tool.put("name", "cdxgen");
        tool.put("version", "12.8.4");
        List<Object> tools = new ArrayList<>();
        tools.add(tool);
        Map<String,Object> toolsEntry = new LinkedHashMap<>();
        toolsEntry.put("components", tools);
        Map<String,Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", "2026-08-24T20:27:58Z");
        metadata.put("tools", toolsEntry);
        sbom.getMetadata().set("metadata", metadata);

        root = new Component("pkg:maven/a/root@1");
        library = new Component("pkg:maven/a/library@1");
        shared = new Component("pkg:maven/a/shared@1");
        duplicate = new DuplicatedComponent(shared);
        library.setProperty(Component.NAME, "library");
        List<Object> references = new ArrayList<>();
        Map<String,Object> vcs = new LinkedHashMap<>();
        vcs.put("type", "vcs");
        vcs.put("url", "https://github.com/a/library");
        references.add(vcs);
        library.setProperty("externalReferences", references);
        shared.setTest(true);
        shared.setPlaceholder(true);
        duplicate.setProperty("bom-ref", "second");

        root.addDependency(library, Dependency.RUNTIME);
        root.addDependency(shared);
        root.addDependency(duplicate);
        library.addDependency(shared);
        shared.addDependency(library);

        mit = new License("MIT");
        mit.setProperty("url", "https://opensource.org/license/mit");
        // the duplicate first, so the order of the license's components differs from the order the
        // components are imported in
        duplicate.addLicense(mit);
        library.addLicense(mit);
        cve = new Vulnerability("CVE-2026-0001");
        library.addVulnerability(cve);

        sbom.setRoot(root);
        sbom.addImportedComponent(library);
        sbom.addImportedComponent(shared);
        sbom.addImportedComponent(duplicate);
    }

    @Test
    public void testTheCopyHasWhatTheOriginalHas() {
        SbomCopy copy = SbomCopy.of(sbom);
        assertEquals("urn:uuid:1", copy.getId());
        assertEquals("CycloneDX", copy.getFormat());
        assertEquals("1.6", copy.getSpecVersion());
        assertEquals("test.json", copy.getSource());
        assertEquals("abc", copy.getSha256());
        assertEquals("2026-08-24T20:27:58Z", copy.getMetadata().getCreated());
        assertEquals(sbom.getMetadata().getTools(), copy.getMetadata().getTools());
        assertEquals(sbom.getMetadataSummary(null), copy.getMetadataSummary(null));
        assertEquals(sbom.toString(), copy.toString());

        assertEquals(root.getId(), copy.getRoot().getId());
        assertEquals(ids(root.getDependencies()), ids(copy.getRoot().getDependencies()));
        assertEquals(Dependency.RUNTIME, copy.getRoot().getDependencyEdges().get(0).type());
        assertEquals(ids(sbom.getImportedComponents()), ids(copy.getImportedComponents()));
        assertEquals("library", copy.getImportedComponents().get(0).getName());
    }

    @Test
    public void testTheCopyIsMadeOfNewNodes() {
        SbomCopy copy = SbomCopy.of(sbom);
        assertNotSame(root, copy.getRoot());
        for (int i = 0; i < sbom.getImportedComponents().size(); i++) {
            assertNotSame(sbom.getImportedComponents().get(i), copy.getImportedComponents().get(i));
        }
        assertNotSame(sbom.getMetadata(), copy.getMetadata());
    }

    @Test
    public void testTheCopyKeepsTheShapeOfTheGraph() {
        SbomCopy copy = SbomCopy.of(sbom);
        Component copiedLibrary = copy.getImportedComponents().get(0);
        Component copiedShared = copy.getImportedComponents().get(1);
        // each node is copied once, so the shared node and the cycle are kept
        assertSame(copiedLibrary, copy.getRoot().getDependencies().get(0));
        assertSame(copiedShared, copiedLibrary.getDependencies().get(0));
        assertSame(copiedLibrary, copiedShared.getDependencies().get(0));
    }

    @Test
    public void testTheCopyKeepsDuplicates() {
        SbomCopy copy = SbomCopy.of(sbom);
        Component copiedShared = copy.getImportedComponents().get(1);
        Component copiedDuplicate = copy.getImportedComponents().get(2);
        assertTrue(copiedDuplicate instanceof DuplicatedComponent);
        assertSame(copiedShared, ((DuplicatedComponent) copiedDuplicate).getOriginal());
        assertEquals(1, ((DuplicatedComponent) copiedDuplicate).getDuplicateNumber());
        assertEquals(List.of(copiedDuplicate), copiedShared.getDuplicates());
        assertEquals("second", copiedDuplicate.getStringProperty("bom-ref"));
        assertTrue(copiedShared.isTest());
        assertTrue(copiedDuplicate.isTest());
        assertTrue(copiedShared.isPlaceholder());
    }

    @Test
    public void testTheCopyKeepsLicensesAndVulnerabilities() {
        SbomCopy copy = SbomCopy.of(sbom);
        Component copiedLibrary = copy.getImportedComponents().get(0);
        Component copiedDuplicate = copy.getImportedComponents().get(2);
        License copiedMit = copiedLibrary.getLicenses().iterator().next();
        assertNotSame(mit, copiedMit);
        assertEquals("https://opensource.org/license/mit", copiedMit.getStringProperty("url"));
        assertSame(copiedMit, copiedDuplicate.getLicenses().iterator().next());
        // in the order of the original license
        assertEquals(List.of(copiedDuplicate, copiedLibrary), new ArrayList<>(copiedMit.getComponents()));

        Vulnerability copiedCve = copiedLibrary.getVulnerabilities().iterator().next();
        assertNotSame(cve, copiedCve);
        assertEquals(List.of(copiedLibrary), new ArrayList<>(copiedCve.getAffectedComponents()));
    }

    @Test
    public void testTheSetterOfTheCopyThrow() {
        SbomCopy copy = SbomCopy.of(sbom);
        Component other = new Component("pkg:maven/a/other@1");
        assertThrows(UnsupportedOperationException.class, () -> copy.setRoot(other));
        assertThrows(UnsupportedOperationException.class, () -> copy.addImportedComponent(other));
        assertThrows(UnsupportedOperationException.class, () -> copy.setProperty("x", "y"));
        assertThrows(UnsupportedOperationException.class, () -> copy.setPropertyIfAbsent("x", "y"));
        assertThrows(UnsupportedOperationException.class, () -> copy.removeProperty(Sbom.SHA256));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testChangingTheCopyDoesNotChangeTheOriginal() {
        SbomCopy copy = SbomCopy.of(sbom);
        Component copiedLibrary = copy.getImportedComponents().get(0);
        copiedLibrary.setProperty(Component.NAME, "renamed");
        ((Map<String,Object>) ((List<Object>) copiedLibrary.getProperty("externalReferences")).get(0))
                .put("url", "changed");
        copiedLibrary.addDependency(new Component("pkg:maven/a/new@1"));
        copy.getImportedComponents().get(1).setTest(false);
        copy.getMetadata().set("x", "y");
        ((Map<String,Object>) copy.getMetadata().get("metadata")).put("timestamp", "changed");

        assertEquals("library", library.getName());
        assertEquals("https://github.com/a/library",
                ((Map<String,Object>) ((List<Object>) library.getProperty("externalReferences")).get(0))
                        .get("url"));
        assertEquals(1, library.getDependencies().size());
        assertTrue(shared.isTest());
        assertNull(sbom.getMetadata().get("x"));
        assertEquals("2026-08-24T20:27:58Z", sbom.getMetadata().getCreated());
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testChangingTheOriginalDoesNotChangeTheCopy() {
        SbomCopy copy = SbomCopy.of(sbom);
        library.setProperty(Component.NAME, "renamed");
        ((List<Object>) library.getProperty("externalReferences")).clear();
        ((Map<String,Object>) sbom.getMetadata().get("metadata")).put("timestamp", "changed");
        root.addDependency(new Component("pkg:maven/a/new@1"));

        Component copiedLibrary = copy.getImportedComponents().get(0);
        assertEquals("library", copiedLibrary.getName());
        assertEquals(1, ((List<Object>) copiedLibrary.getProperty("externalReferences")).size());
        assertEquals("2026-08-24T20:27:58Z", copy.getMetadata().getCreated());
        assertEquals(3, copy.getRoot().getDependencies().size());
    }

    @Test
    public void testACopyIsNotCopiedAgain() {
        SbomCopy copy = SbomCopy.of(sbom);
        assertSame(copy, SbomCopy.of(copy));
    }

    @Test
    public void testAnSbomWithoutRoot() {
        SbomCopy copy = SbomCopy.of(new Sbom("urn:uuid:2", "SPDX", "SPDX-2.3", "empty.json"));
        assertNull(copy.getRoot());
        assertTrue(copy.getImportedComponents().isEmpty());
        assertEquals("SPDX", copy.getFormat());
        assertTrue(copy.getMetadata().isEmpty());
    }

    @Test
    public void testNull() {
        assertThrows(IllegalArgumentException.class, () -> SbomCopy.of(null));
    }

    @Test
    public void testTheCopyKeepsTheTypesOfEdges() {
        Component a = new Component("pkg:maven/a/a@1");
        Component b = new Component("pkg:maven/a/b@1");
        Component c = new Component("pkg:maven/a/c@1");
        // an edge without a type is replaced by a typed one to the same target
        a.addDependency(b);
        a.addDependency(b, Dependency.RUNTIME);
        // two typed edges to the same target are both kept
        a.addDependency(c, Dependency.BUILD);
        a.addDependency(c, Dependency.TEST);
        Sbom edges = new Sbom("urn:uuid:3", "CycloneDX", "1.6", "edges.json");
        edges.setRoot(a);

        Component copied = SbomCopy.of(edges).getRoot();
        assertEquals(edges(a), edges(copied));
        assertEquals(List.of("pkg:maven/a/b@1 RUNTIME", "pkg:maven/a/c@1 BUILD", "pkg:maven/a/c@1 TEST"),
                edges(copied));
        assertSame(copied.getDependencyEdges().get(1).target(), copied.getDependencyEdges().get(2).target());
    }

    @Test
    public void testDuplicatesReachedOutOfOrderKeepTheirNumbers() {
        Component original = new Component("pkg:maven/a/original@1");
        DuplicatedComponent first = new DuplicatedComponent(original);
        DuplicatedComponent second = new DuplicatedComponent(original);
        first.setProperty("bom-ref", "first");
        second.setProperty("bom-ref", "second");
        Sbom duplicates = new Sbom("urn:uuid:4", "CycloneDX", "1.6", "duplicates.json");
        // the second duplicate is reached before the first, and both before the original
        duplicates.addImportedComponent(second);
        duplicates.addImportedComponent(first);
        duplicates.addImportedComponent(original);

        SbomCopy copy = SbomCopy.of(duplicates);
        DuplicatedComponent copiedSecond = (DuplicatedComponent) copy.getImportedComponents().get(0);
        DuplicatedComponent copiedFirst = (DuplicatedComponent) copy.getImportedComponents().get(1);
        Component copiedOriginal = copy.getImportedComponents().get(2);
        assertEquals("second", copiedSecond.getStringProperty("bom-ref"));
        assertEquals(second.getDuplicateNumber(), copiedSecond.getDuplicateNumber());
        assertEquals("first", copiedFirst.getStringProperty("bom-ref"));
        assertEquals(first.getDuplicateNumber(), copiedFirst.getDuplicateNumber());
        assertEquals(List.of(copiedFirst, copiedSecond), copiedOriginal.getDuplicates());
    }

    @Test
    public void testAComponentReachedOnlyThroughALicenseOrAVulnerability() {
        Component a = new Component("pkg:maven/a/a@1");
        // neither is imported, nor a dependency of anything that is
        Component licensed = new Component("pkg:maven/a/licensed@1");
        Component affected = new Component("pkg:maven/a/affected@1");
        licensed.setProperty(Component.NAME, "licensed");
        affected.setProperty(Component.NAME, "affected");
        License apache = new License("Apache-2.0");
        a.addLicense(apache);
        licensed.addLicense(apache);
        Vulnerability vulnerability = new Vulnerability("CVE-2026-0002");
        a.addVulnerability(vulnerability);
        affected.addVulnerability(vulnerability);
        Sbom reached = new Sbom("urn:uuid:5", "CycloneDX", "1.6", "reached.json");
        reached.addImportedComponent(a);

        Component copiedA = SbomCopy.of(reached).getImportedComponents().get(0);
        List<Component> licensedBy = new ArrayList<>(copiedA.getLicenses().iterator().next().getComponents());
        assertEquals(2, licensedBy.size());
        assertSame(copiedA, licensedBy.get(0));
        assertNotSame(licensed, licensedBy.get(1));
        assertEquals("licensed", licensedBy.get(1).getName());
        assertTrue(licensedBy.get(1).getLicenses().contains(copiedA.getLicenses().iterator().next()));

        List<Component> affects = new ArrayList<>(
                copiedA.getVulnerabilities().iterator().next().getAffectedComponents());
        assertEquals(2, affects.size());
        assertSame(copiedA, affects.get(0));
        assertNotSame(affected, affects.get(1));
        assertEquals("affected", affects.get(1).getName());
    }

    @Test
    public void testAVulnerabilityAddedThroughADuplicate() {
        Component original = new Component("pkg:maven/a/original@1");
        DuplicatedComponent copyOf = new DuplicatedComponent(original);
        Vulnerability vulnerability = new Vulnerability("CVE-2026-0003");
        // a duplicate attaches a vulnerability to the component it duplicates
        copyOf.addVulnerability(vulnerability);
        Sbom vulnerable = new Sbom("urn:uuid:6", "CycloneDX", "1.6", "vulnerable.json");
        vulnerable.addImportedComponent(copyOf);

        Component copiedDuplicate = SbomCopy.of(vulnerable).getImportedComponents().get(0);
        Component copiedOriginal = ((DuplicatedComponent) copiedDuplicate).getOriginal();
        assertEquals(original.getVulnerabilities().size(), copiedOriginal.getVulnerabilities().size());
        assertEquals(copyOf.getVulnerabilities().size(), copiedDuplicate.getVulnerabilities().size());
        Vulnerability copied = copiedOriginal.getVulnerabilities().iterator().next();
        assertNotSame(vulnerability, copied);
        assertEquals(List.of(copiedOriginal), new ArrayList<>(copied.getAffectedComponents()));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testASetValuedPropertyIsCopied() {
        Map<String,Object> hash = new LinkedHashMap<>();
        hash.put("alg", "SHA-256");
        Set<Object> hashes = new LinkedHashSet<>();
        hashes.add("first");
        hashes.add(hash);
        hashes.add("last");
        library.setProperty("hashes", hashes);

        Component copiedLibrary = SbomCopy.of(sbom).getImportedComponents().get(0);
        Set<Object> copied = (Set<Object>) copiedLibrary.getProperty("hashes");
        assertNotSame(hashes, copied);
        assertEquals(new ArrayList<>(hashes), new ArrayList<>(copied));
        Map<String,Object> copiedHash = (Map<String,Object>) new ArrayList<>(copied).get(1);
        assertNotSame(hash, copiedHash);

        copied.add("added");
        copiedHash.put("alg", "changed");
        assertEquals(3, hashes.size());
        assertEquals("SHA-256", hash.get("alg"));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testChangingDeepMetadataOfTheCopyDoesNotChangeTheOriginal() {
        SbomCopy copy = SbomCopy.of(sbom);
        Map<String,Object> tools = (Map<String,Object>) ((Map<String,Object>) copy.getMetadata()
                .get("metadata")).get("tools");
        List<Object> components = (List<Object>) tools.get("components");
        ((Map<String,Object>) components.get(0)).put("version", "changed");
        components.add(Map.of("name", "added"));

        List<Object> originalComponents = (List<Object>) ((Map<String,Object>) ((Map<String,Object>) sbom
                .getMetadata().get("metadata")).get("tools")).get("components");
        assertEquals(1, originalComponents.size());
        assertEquals("12.8.4", ((Map<String,Object>) originalComponents.get(0)).get("version"));
    }

    @Test
    public void testTheCopyKeepsLocations() {
        sbom.addLocation(new Location(1, 200));
        root.addLocation(new Location(10, 20));
        library.addLocation(new Location(22, 32));
        // a component the document lists twice: the original entry, then the duplicate's
        shared.addLocation(new Location(40, 50));
        duplicate.addLocation(new Location(60, 70));
        mit.addLocation(new Location(30, 31));
        cve.addLocation(new Location(80, 90));

        SbomCopy copy = SbomCopy.of(sbom);
        Component copiedLibrary = copy.getImportedComponents().get(0);
        Component copiedShared = copy.getImportedComponents().get(1);
        Component copiedDuplicate = copy.getImportedComponents().get(2);
        assertEquals(sbom.getLocations(), copy.getLocations());
        assertEquals(root.getLocations(), copy.getRoot().getLocations());
        assertEquals(library.getLocations(), copiedLibrary.getLocations());
        assertEquals(shared.getLocations(), copiedShared.getLocations());
        assertEquals(duplicate.getLocations(), copiedDuplicate.getLocations());
        assertEquals(shared.getEntryLocations(), copiedDuplicate.getEntryLocations());
        assertEquals(mit.getLocations(), copiedLibrary.getLicenses().iterator().next().getLocations());
        assertEquals(cve.getLocations(),
                copiedLibrary.getVulnerabilities().iterator().next().getLocations());

        // a location added to the copy is not added to the original
        copiedLibrary.addLocation(new Location(100, 110));
        assertEquals(List.of(new Location(22, 32)), library.getLocations());
        assertThrows(UnsupportedOperationException.class, () -> copy.addLocation(new Location(5)));
    }

    private static List<String> edges(Component component) {
        List<String> edges = new ArrayList<>();
        for (Dependency edge : component.getDependencyEdges()) {
            edges.add(edge.target().getId() + " " + edge.type());
        }
        return edges;
    }

    private static List<String> ids(List<? extends Node> nodes) {
        List<String> ids = new ArrayList<>();
        for (Node node : nodes) {
            ids.add(node.getId());
        }
        return ids;
    }
}
