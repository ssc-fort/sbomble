/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.model.Index;
import io.sbomble.model.Node;
import io.sbomble.spi.DataProvider;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Common super type of the data providers that answer from the SBOM document that is loaded.
 *
 * <p>These are the providers sbomble ships with, and they are the document: what they return about a
 * component, a license or a vulnerability is what the document says about it -- the fields it records for
 * the node, and the relationships it puts the node in. Every value can be traced to an element of the
 * document. Nothing sbomble worked out for itself is in here: not the ids it had to generate where the
 * document gave none, not the inverse of a relationship the document only states in one direction, and
 * not a value renamed or filled in by a parser. What a document does not say, this provider does not
 * answer; whatever else is worth knowing about a node is the business of another provider.</p>
 *
 * <p>All three report the id <code>sbom</code> and the name <code>SBOM</code>. The id has to be unique
 * within a response, not across the server: a response is about one node, so it carries at most one of
 * the three, and the block reads the same whether the node is a component, a license or a
 * vulnerability.</p>
 *
 * <p>They are always available: they need nothing but the document, and say they do not know a node
 * while no document is loaded.</p>
 *
 * <p>These are not extensions and are not found by the service loader. They are part of the server, so
 * the server constructs them and gives them the model directly -- which is why they are the one kind of
 * service that sees more than {@link io.sbomble.spi.Context} offers. An extension gets the document and
 * its own settings, and nothing of the domain model; that is what lets an extension be built against the
 * SPI alone.</p>
 *
 * @author jens dietrich
 */
abstract class SbomDataProvider implements DataProvider {

    /** The id all providers of this package report, see the class comment. */
    static final String ID = "sbom";

    /** The name all providers of this package report, used as the header of their block in a UI. */
    static final String NAME = "SBOM";

    /**
     * The index of the SBOM that is loaded, asked for when it is needed rather than kept: the server
     * builds a new index for every document it imports, and a provider answers about whichever one is
     * loaded when it is asked.
     */
    private final Supplier<Index> index;

    SbomDataProvider(Supplier<Index> index) {
        this.index = Objects.requireNonNull(index, "a provider needs the model to answer from");
    }

    @Override
    public final String id() {
        return ID;
    }

    @Override
    public final String name() {
        return NAME;
    }

    /**
     * The three providers of this package share their id, so they describe themselves as the one
     * provider a client sees, rather than one description per kind of node.
     */
    @Override
    public final String about() {
        return "What the SBOM document that is loaded says about a component, a license or a "
                + "vulnerability: the fields it records for the node, and the relationships it puts the "
                + "node in. Every value here can be traced to an element of the document -- what "
                + "sbomble worked out for itself is not part of this answer.";
    }

    /** Never throws: the document is in memory, there is no backend that could be unavailable. */
    @Override
    public final void available() {}

    @Override
    public final Map<String,Object> data(String id) {
        if (id == null || id.trim().isEmpty()) {
            throw new IllegalArgumentException("the id of a node must not be empty");
        }
        Index current = this.index.get();
        Node node = node(current, id);
        if (node == null) {
            // the document does not have this node -- it may still be one another provider knows
            throw new IllegalArgumentException("the SBOM that is loaded has no node with the id " + id);
        }
        // the fields the document records for the node first, in the order the document has them, and
        // then the relationships it puts the node in
        Map<String,Object> data = new LinkedHashMap<>(node.getProperties());
        relationships(current, node, data);
        return data;
    }

    /**
     * The node the id names, null if the document that is loaded does not have one.
     * @param index the index of the SBOM that is currently loaded, never null
     * @param id the id of a component, license or vulnerability
     */
    abstract Node node(Index index, String id);

    /**
     * Adds the relationships the document puts this node in, e.g. the licenses of a component or the
     * components a license is used by.
     */
    abstract void relationships(Index index, Node node, Map<String,Object> data);
}
