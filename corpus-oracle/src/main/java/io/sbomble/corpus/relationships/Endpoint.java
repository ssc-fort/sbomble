package io.sbomble.corpus.relationships;

import java.util.Set;

/**
 * One end of a relationship a document states.
 *
 * <p>One of: {@link Component}, {@link File}, {@link Snippet}, {@link Service}, {@link Subject},
 * {@link Unresolved}.</p>
 *
 * <p>Only a {@link Component} has ids, so only a {@link Component} can be looked for in what sbomble
 * read. The other cases are the ends a comparison cannot reach, and naming them apart is what lets the
 * report say why rather than only how many.</p>
 */
public interface Endpoint {

    /** How the document named this end: an SPDX element id, or a CycloneDX bom-ref. */
    String reference();

    /**
     * A package or component, as the ids it could be identified by.
     *
     * @param reference how the document named it
     * @param ids       the ids {@code Ids.componentId} gives it, one per locator it carries
     */
    record Component(String reference, Set<String> ids) implements Endpoint {
    }

    /** An SPDX file. */
    record File(String reference) implements Endpoint {
    }

    /** An SPDX snippet. */
    record Snippet(String reference) implements Endpoint {
    }

    /** A CycloneDX service. */
    record Service(String reference) implements Endpoint {
    }

    /** The document itself: {@code SPDXRef-DOCUMENT}, or an external document reference. */
    record Subject(String reference) implements Endpoint {
    }

    /**
     * An end the document names and does not declare: a dangling bom-ref, an SPDX element id that no
     * package, file or snippet carries, {@code NONE} and {@code NOASSERTION}.
     */
    record Unresolved(String reference) implements Endpoint {
    }
}
