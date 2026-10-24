package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Document;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What the two readers made of the relationships of one document.
 *
 * <p>What sbomble does with the type decides before any edge is looked for. An edge between two
 * components says nothing about which relationship put it there: another relationship over the same
 * pair, or the attachment of a component the document left unreachable, would otherwise make a
 * relationship sbomble never mapped look preserved.</p>
 *
 * <p>An edge is looked for in the direction sbomble should hold it, which {@link Types#inverse} says:
 * the direction the document states for most types, and the other way for the types sbomble reads
 * backwards. An edge the other way is {@link Treatment#REVERSED} rather than a drop.</p>
 *
 * @param document the document both read
 * @param stated   the relationships the document states, as the document states them
 * @param sbomble  the dependency edges sbomble holds for the document
 */
public record Reading(Document document, List<Stated> stated, Set<Edge> sbomble) {

    /** What became of a relationship the document states. */
    public Treatment treatment(Stated relationship) {
        if (!(relationship.from() instanceof Endpoint.Component from)
                || !(relationship.to() instanceof Endpoint.Component to)) {
            return unreachable(relationship);
        }
        if (!Types.mapped(relationship.type())) {
            return Treatment.UNMAPPED_TYPE;
        }
        if (Types.NESTED_COMPONENT_FIELD.equals(relationship.type()) && statesAGraph()) {
            return Treatment.DISCARDED_NESTING;
        }
        Endpoint.Component tail = Types.inverse(relationship.type()) ? to : from;
        Endpoint.Component head = Types.inverse(relationship.type()) ? from : to;
        if (held(tail, head)) {
            return Types.dependency(relationship.type()) ? Treatment.PRESERVED : Treatment.COLLAPSED;
        }
        if (held(head, tail)) {
            return Treatment.REVERSED;
        }
        return self(from, to) ? Treatment.SELF_REFERENCE : Treatment.UNEXPLAINED;
    }

    /** The edges sbomble holds that no relationship of the document states. */
    public Set<Edge> invented() {
        Set<Edge> invented = new LinkedHashSet<>(sbomble);
        for (Stated relationship : stated) {
            if (relationship.from() instanceof Endpoint.Component from
                    && relationship.to() instanceof Endpoint.Component to) {
                invented.removeAll(edges(from, to));
            }
        }
        return invented;
    }

    /** Whether sbomble holds every relationship the document states, as the kind it was, and no other. */
    public boolean agrees() {
        for (Stated relationship : stated) {
            Treatment treatment = treatment(relationship);
            if (treatment != Treatment.PRESERVED && !treatment.unreachable()) {
                return false;
            }
        }
        return invented().isEmpty();
    }

    /**
     * What kind of end a comparison of edges cannot reach, taking the end that is not a component --
     * the source where neither is, because a relationship is stated from its source.
     */
    private Treatment unreachable(Stated relationship) {
        Endpoint end = relationship.from() instanceof Endpoint.Component
                ? relationship.to() : relationship.from();
        if (end instanceof Endpoint.File || end instanceof Endpoint.Snippet) {
            return Treatment.UNREACHABLE_FILE;
        }
        return end instanceof Endpoint.Subject
                ? Treatment.UNREACHABLE_SUBJECT : Treatment.UNREACHABLE_PLACEHOLDER;
    }

    /**
     * Whether the document states a dependency graph, which is what decides whether sbomble reads the
     * nesting of a CycloneDX document at all.
     */
    private boolean statesAGraph() {
        for (Stated relationship : stated) {
            if (Types.DEPENDS_ON_FIELD.equals(relationship.type())
                    || Types.PROVIDES_FIELD.equals(relationship.type())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the two ends are one component, which is what sbomble reads them as: by an id they share.
     *
     * <p>Asked only of a relationship sbomble holds no edge for. Two entries of one component are two
     * ends that share an id as well, and sbomble does hold an edge between those, so an edge decides
     * before identity does.</p>
     */
    private boolean self(Endpoint.Component from, Endpoint.Component to) {
        for (String tail : from.ids()) {
            if (to.ids().contains(tail)) {
                return true;
            }
        }
        return false;
    }

    /** Whether sbomble holds an edge from one of these components to the other. */
    private boolean held(Endpoint.Component tail, Endpoint.Component head) {
        for (String from : tail.ids()) {
            for (String to : head.ids()) {
                if (sbomble.contains(new Edge(from, to))) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The edges that would join these two components, one per pair of ids and per direction. */
    private List<Edge> edges(Endpoint.Component from, Endpoint.Component to) {
        List<Edge> edges = new ArrayList<>();
        for (String tail : from.ids()) {
            for (String head : to.ids()) {
                edges.add(new Edge(tail, head));
                edges.add(new Edge(head, tail));
            }
        }
        return edges;
    }
}
