/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.model.CurrentSbom;
import io.sbomble.model.Index;
import io.sbomble.model.Node;
import io.sbomble.spi.DataProvider;

import java.util.Map;

/**
 * Common super type of the data providers that answer from the SBOM document that is loaded.
 *
 * <p>These are the providers sbomble ships with. They are what the API used to return before properties
 * were sourced from providers: the properties of a node as the document recorded them, in the order the
 * document had them. Everything a document does not say is the business of another provider.</p>
 *
 * <p>All three report the id <code>sbom</code> and the name <code>SBOM</code>. The id has to be unique
 * within a response, not across the server: a response is about one node, so it carries at most one of
 * the three, and the block reads the same whether the node is a component, a license or a
 * vulnerability.</p>
 *
 * <p>They are always available: they need nothing but the document, and answer an empty map while no
 * document is loaded.</p>
 *
 * @author jens dietrich
 */
abstract class SbomDataProvider implements DataProvider {

    /** The id all providers of this package report, see the class comment. */
    static final String ID = "sbom";

    /** The name all providers of this package report, used as the header of their block in a UI. */
    static final String NAME = "SBOM";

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
        return "The properties of a component, license or vulnerability as recorded in the SBOM document "
                + "that is loaded, in the order the document has them. What the document says about a "
                + "license or a vulnerability of a component is a property of that node rather than of "
                + "the component.";
    }

    /** Never throws: the document is in memory, there is no backend that could be unavailable. */
    @Override
    public final void available() {}

    @Override
    public final Map<String,Object> data(String id) {
        if (id == null || id.trim().isEmpty()) {
            throw new IllegalArgumentException("the id of a node must not be empty");
        }
        Node node = node(CurrentSbom.get(), id);
        if (node == null) {
            // the document does not have this node -- it may still be one another provider knows
            throw new IllegalArgumentException("the SBOM that is loaded has no node with the id " + id);
        }
        return node.getProperties();
    }

    /**
     * The node the id names, null if the document that is loaded does not have one.
     * @param index the index of the SBOM that is currently loaded, never null
     * @param id the id of a component, license or vulnerability
     */
    abstract Node node(Index index, String id);
}
