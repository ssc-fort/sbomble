package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Document;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReadingTest {

    private static final Document DOCUMENT =
            Document.of(Path.of("corpus", "spdx#tool#repository.json")).orElseThrow();

    private static final Endpoint A = new Endpoint.Component("SPDXRef-a", Set.of("a"));
    private static final Endpoint B = new Endpoint.Component("SPDXRef-b", Set.of("b"));

    /** A reading of one relationship and the edges sbomble holds. */
    private static Reading reading(Stated relationship, Edge... edges) {
        return new Reading(DOCUMENT, List.of(relationship), Set.of(edges));
    }

    private static Treatment treatment(Stated relationship, Edge... edges) {
        return reading(relationship, edges).treatment(relationship);
    }

    @Test
    void preservesADependencyHeldAsStated() {
        Stated dependsOn = new Stated("DEPENDS_ON", A, B);
        assertEquals(Treatment.PRESERVED, treatment(dependsOn, new Edge("a", "b")));
    }

    /** An inverse type is held the other way round, and that is the direction it is looked for in. */
    @Test
    void preservesAnInverseDependencyHeldTheOtherWayRound() {
        Stated dependencyOf = new Stated("DEPENDENCY_OF", A, B);
        assertEquals(Treatment.PRESERVED, treatment(dependencyOf, new Edge("b", "a")));
    }

    /** A component carries several ids where the document gives it several locators. */
    @Test
    void preservesADependencyHeldUnderAnotherIdOfTheSameComponent() {
        Endpoint two = new Endpoint.Component("SPDXRef-b", Set.of("b", "b-by-its-cpe"));
        Stated dependsOn = new Stated("DEPENDS_ON", A, two);
        assertEquals(Treatment.PRESERVED, treatment(dependsOn, new Edge("a", "b-by-its-cpe")));
    }

    @Test
    void collapsesContainmentHeldAsADependency() {
        Stated contains = new Stated("CONTAINS", A, B);
        assertEquals(Treatment.COLLAPSED, treatment(contains, new Edge("a", "b")));
    }

    @Test
    void reversesADependencyHeldBackwards() {
        Stated dependsOn = new Stated("DEPENDS_ON", A, B);
        assertEquals(Treatment.REVERSED, treatment(dependsOn, new Edge("b", "a")));
    }

    @Test
    void dropsATypeSbombleDoesNotMap() {
        Stated generates = new Stated("GENERATES", A, B);
        assertEquals(Treatment.UNMAPPED_TYPE, treatment(generates));
    }

    /**
     * A type sbomble maps nothing of is dropped although an edge joins the two components: the edge
     * came from somewhere else, i.e. from the attachment of a component left unreachable.
     */
    @Test
    void dropsATypeSbombleDoesNotMapThoughAnEdgeJoinsTheTwo() {
        Stated generates = new Stated("GENERATES", A, B);
        assertEquals(Treatment.UNMAPPED_TYPE, treatment(generates, new Edge("a", "b")));
    }

    /**
     * Nesting is read only where the document states no dependency graph, so nesting beside a graph is
     * dropped -- and dropped although the graph states a dependency over the same two components,
     * because the edge that joins them is that dependency and not the nesting.
     */
    @Test
    void dropsNestingDiscardedBecauseTheDocumentStatesAGraph() {
        Stated nesting = new Stated(Types.NESTED_COMPONENT_FIELD, A, B);
        Stated graph = new Stated(Types.DEPENDS_ON_FIELD, A, B);
        Reading reading =
                new Reading(DOCUMENT, List.of(nesting, graph), Set.of(new Edge("a", "b")));
        assertEquals(Treatment.DISCARDED_NESTING, reading.treatment(nesting));
        assertEquals(Treatment.PRESERVED, reading.treatment(graph));
    }

    @Test
    void dropsNestingUnexplainedWhereTheDocumentStatesNoGraph() {
        Stated nesting = new Stated(Types.NESTED_COMPONENT_FIELD, A, B);
        assertEquals(Treatment.UNEXPLAINED, treatment(nesting));
    }

    /**
     * A relationship from a component to itself: sbomble takes dependencies to be a set of other
     * components, so it holds no edge for one.
     */
    @Test
    void dropsARelationshipStatedFromAComponentToItself() {
        Stated itself = new Stated("DEPENDS_ON", A, new Endpoint.Component("SPDXRef-a", Set.of("a")));
        assertEquals(Treatment.SELF_REFERENCE, treatment(itself));
    }

    /**
     * Two entries of one component are two ends of one id as well. sbomble holds the edge there, because
     * the entries are two components to it, so the edge decides and the relationship is preserved.
     */
    @Test
    void preservesARelationshipBetweenTwoEntriesOfOneComponent() {
        Stated entries = new Stated("DEPENDS_ON", A, new Endpoint.Component("SPDXRef-a-2", Set.of("a")));
        assertEquals(Treatment.PRESERVED, treatment(entries, new Edge("a", "a")));
    }

    @Test
    void dropsAMappedTypeNoEdgeWasHeldFor() {
        Stated dependsOn = new Stated("DEPENDS_ON", A, B);
        assertEquals(Treatment.UNEXPLAINED, treatment(dependsOn));
    }

    @Test
    void reachesNoRelationshipAnEndOfWhichIsNotAComponent() {
        Endpoint file = new Endpoint.File("SPDXRef-file");
        assertEquals(Treatment.UNREACHABLE_FILE, treatment(new Stated("CONTAINS", A, file)));
        assertEquals(Treatment.UNREACHABLE_FILE, treatment(new Stated("CONTAINS", file, A)));
        assertEquals(Treatment.UNREACHABLE_FILE,
                treatment(new Stated("CONTAINS", A, new Endpoint.Snippet("SPDXRef-snippet"))));
        assertEquals(Treatment.UNREACHABLE_SUBJECT,
                treatment(new Stated("DESCRIBES", new Endpoint.Subject("SPDXRef-DOCUMENT"), A)));
        assertEquals(Treatment.UNREACHABLE_PLACEHOLDER,
                treatment(new Stated("DEPENDS_ON", A, new Endpoint.Unresolved("NOASSERTION"))));
        assertEquals(Treatment.UNREACHABLE_PLACEHOLDER,
                treatment(new Stated("dependsOn", A, new Endpoint.Service("ref-s"))));
    }

    @Test
    void holdsAsInventedAnEdgeNoRelationshipStates() {
        Stated dependsOn = new Stated("DEPENDS_ON", A, B);
        Reading reading = reading(dependsOn, new Edge("a", "b"), new Edge("a", "c"));
        assertEquals(Set.of(new Edge("a", "c")), reading.invented());
        assertFalse(reading.agrees());
    }

    /** A relationship a comparison cannot reach is not a disagreement. */
    @Test
    void agreesWhereEveryRelationshipItCanReachWasPreserved() {
        Stated dependsOn = new Stated("DEPENDS_ON", A, B);
        Stated file = new Stated("CONTAINS", A, new Endpoint.File("SPDXRef-file"));
        Reading reading =
                new Reading(DOCUMENT, List.of(dependsOn, file), Set.of(new Edge("a", "b")));
        assertTrue(reading.agrees());
    }
}
