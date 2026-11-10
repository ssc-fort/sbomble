/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.Dependency;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Ids;
import io.sbomble.model.License;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the rules the domain model itself enforces: deduplication, and where a vulnerability goes.
 *
 * @author jens dietrich
 */
public class DomainModelTest {

    private static final String ID = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";

    @Test
    public void testTheFirstImportCreatesAComponent() {
        DomainModel model = new DomainModel();
        Component component = model.importComponent(ID);
        assertFalse(component.isDuplicate());
        assertEquals(1, component.getDuplicateCount());
        assertSame(component, model.getComponent(ID));
    }

    @Test
    public void testFurtherImportsCreateDuplicates() {
        DomainModel model = new DomainModel();
        Component component = model.importComponent(ID);
        Component second = model.importComponent(ID);
        Component third = model.importComponent(ID);

        assertTrue(second.isDuplicate());
        assertTrue(third.isDuplicate());
        assertEquals(1, ((DuplicatedComponent) second).getDuplicateNumber());
        assertEquals(2, ((DuplicatedComponent) third).getDuplicateNumber());
        assertEquals(3, component.getDuplicateCount());
        assertEquals(3, second.getDuplicateCount());
        assertEquals(3, third.getDuplicateCount());
        // the index keeps the component, the duplicates hang off it
        assertSame(component, model.getComponent(ID));
        assertEquals(2, component.getDuplicates().size());
        assertEquals(2, model.getDuplicatedComponents().size());
    }

    /** A dependency stated with two kinds is two edges, but one dependency. */
    @Test
    public void testTwoKindsForOneDependencyAreBothKept() {
        DomainModel model = new DomainModel();
        Component program = model.importComponent("pkg:maven/g/program@1.0");
        Component library = model.importComponent(ID);

        program.addDependency(library, Dependency.TEST);
        program.addDependency(library, Dependency.RUNTIME);

        assertEquals(Arrays.asList(library), program.getDependencies());
        List<Dependency> edges = program.getDependencyEdges();
        assertEquals(2, edges.size());
        assertEquals(Dependency.TEST, edges.get(0).type());
        assertEquals(Dependency.RUNTIME, edges.get(1).type());
    }

    /** The same edge twice is one edge, and an unstated kind does not displace a stated one. */
    @Test
    public void testAnEdgeIsRecordedOnce() {
        DomainModel model = new DomainModel();
        Component program = model.importComponent("pkg:maven/g/program@1.0");
        Component library = model.importComponent(ID);

        program.addDependency(library, Dependency.RUNTIME);
        program.addDependency(library, Dependency.RUNTIME);
        program.addDependency(library);

        List<Dependency> edges = program.getDependencyEdges();
        assertEquals(1, edges.size());
        assertEquals(Dependency.RUNTIME, edges.get(0).type());
    }

    /** A kindless edge is replaced by the kind a document states later. */
    @Test
    public void testAStatedKindReplacesAnUnstatedOne() {
        DomainModel model = new DomainModel();
        Component program = model.importComponent("pkg:maven/g/program@1.0");
        Component library = model.importComponent(ID);

        program.addDependency(library);
        program.addDependency(library, Dependency.CONTAINS);

        List<Dependency> edges = program.getDependencyEdges();
        assertEquals(1, edges.size());
        assertEquals(Dependency.CONTAINS, edges.get(0).type());
        assertEquals(1, program.getDependencies().size());
    }

    /** The dependencies are the distinct targets of the edges, whichever path recorded them. */
    @Test
    public void testTheDependenciesAreTheDistinctTargetsOfTheEdges() {
        DomainModel model = new DomainModel();
        Component program = model.importComponent("pkg:maven/g/program@1.0");
        Component a = model.importComponent(ID);
        Component b = model.importComponent("pkg:maven/g/b@1.0");

        program.addDependency(a, Dependency.TEST);
        program.addDependency(a, Dependency.RUNTIME);
        program.addDependency(a, Dependency.TEST);
        program.addDependency(b);
        program.addDependency(b, Dependency.CONTAINS);
        program.addDependency(program, Dependency.DEPENDS_ON);

        List<Component> expected = new ArrayList<>();
        for (Dependency edge : program.getDependencyEdges()) {
            if (!expected.contains(edge.target())) {
                expected.add(edge.target());
            }
        }
        assertEquals(expected, program.getDependencies());
        assertEquals(Arrays.asList(a, b), program.getDependencies());
    }

    /** Vulnerabilities are reachable from components only, never from duplicated components. */
    @Test
    public void testAVulnerabilityRecordedForADuplicateGoesToTheComponent() {
        DomainModel model = new DomainModel();
        Component component = model.importComponent(ID);
        Component duplicate = model.importComponent(ID);
        Vulnerability vulnerability = model.resolveVulnerability("CVE-2021-44228");

        duplicate.addVulnerability(vulnerability);

        assertTrue(duplicate.getVulnerabilities().isEmpty(),
                "a duplicated component must not hold vulnerabilities");
        assertTrue(component.getVulnerabilities().contains(vulnerability));
        // and the vulnerability affects the component, once
        assertEquals(1, vulnerability.getAffectedComponents().size());
        assertSame(component, vulnerability.getAffectedComponents().iterator().next());
    }

    @Test
    public void testTheSameVulnerabilityOnComponentAndDuplicateIsRecordedOnce() {
        DomainModel model = new DomainModel();
        Component component = model.importComponent(ID);
        Component duplicate = model.importComponent(ID);
        Vulnerability vulnerability = model.resolveVulnerability("CVE-2021-44228");

        component.addVulnerability(vulnerability);
        duplicate.addVulnerability(vulnerability);

        assertEquals(1, component.getVulnerabilities().size());
        assertEquals(1, vulnerability.getAffectedComponents().size());
    }

    /** Licenses are different: they are recorded per entry, because entries can declare different ones. */
    @Test
    public void testLicensesStayWithTheEntryThatDeclaredThem() {
        DomainModel model = new DomainModel();
        Component component = model.importComponent(ID);
        Component duplicate = model.importComponent(ID);
        License apache = model.resolveLicense("Apache-2.0");
        License mit = model.resolveLicense("MIT");

        component.addLicense(apache);
        duplicate.addLicense(mit);

        assertEquals(1, component.getLicenses().size());
        assertTrue(component.getLicenses().contains(apache));
        assertEquals(1, duplicate.getLicenses().size());
        assertTrue(duplicate.getLicenses().contains(mit));
    }

    /**
     * A generated id is not an identity: it only says the document gave the component neither a purl nor
     * a CPE. Two such components are two components, even when they have the same name -- a document
     * whose root and whose first module are both called "pom.xml" must not collapse into one.
     */
    @Test
    public void testGeneratedIdsAreMadeUniqueRatherThanDuplicated() {
        DomainModel model = new DomainModel();
        String generated = Ids.componentId(null, null, "pom.xml", null);
        Component first = model.importComponent(generated);
        Component second = model.importComponent(generated);
        Component third = model.importComponent(generated);

        assertEquals("pseudoid:component:pom.xml", first.getId());
        assertEquals("pseudoid:component:pom.xml:2", second.getId());
        assertEquals("pseudoid:component:pom.xml:3", third.getId());
        assertFalse(second.isDuplicate(), "a generated id must not make a duplicated component");
        assertFalse(third.isDuplicate());
        assertEquals(0, model.getDuplicatedComponents().size());
        assertEquals(1, first.getDuplicateCount());
        assertEquals(3, model.getComponents().size());
    }

    @Test
    public void testResolvingAReferenceDoesNotCreateADuplicate() {
        DomainModel model = new DomainModel();
        Component resolved = model.resolveComponent(ID);
        assertTrue(resolved.isPlaceholder());
        // the reference was resolved before the component was imported, the import fills it in
        Component imported = model.importComponent(ID);
        assertSame(resolved, imported);
        assertFalse(imported.isPlaceholder());
        assertEquals(0, model.getDuplicatedComponents().size());
    }
}
