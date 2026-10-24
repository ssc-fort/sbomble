package io.sbomble.corpus.relationships;

/**
 * What became of a relationship a document states, once sbomble had read the document.
 *
 * <p>The {@link #dropped()} cases are one outcome -- sbomble holds nothing -- told apart by its
 * cause. {@link #UNEXPLAINED} is the one of them with no cause, so it measures what this pass does not
 * yet understand and is meant to stay empty. The three unreachable cases are not an outcome at all: they are the ends a comparison of
 * edges cannot reach, told apart by what sbomble does with such an end instead.</p>
 */
public enum Treatment {

    /** sbomble holds it as a dependency, and the document stated a dependency. */
    PRESERVED("preserved"),

    /**
     * sbomble holds it as a dependency, and the document stated something else: containment, a
     * prerequisite, a link. The relationship survives, the kind it was does not.
     */
    COLLAPSED("collapsed"),

    /**
     * sbomble holds an edge between the two components, and it runs the other way: the direction it
     * reads this type in is the wrong one, or it read the type as one it inverts and should not.
     */
    REVERSED("reversed"),

    /** Dropped: sbomble maps no relationship of this type. */
    UNMAPPED_TYPE("unmapped-type"),

    /** Dropped: a nested component of a CycloneDX document that states a dependency graph as well. */
    DISCARDED_NESTING("discarded-nesting"),

    /**
     * Dropped: the relationship is stated from a component to itself. sbomble takes the dependencies of
     * a component to be a set of other components, so it drops a self reference rather than hold an edge
     * that says nothing. The tools state them where their own identity scheme lost what made the two
     * ends differ: a python extra, a maven classifier, a module and its own artifact.
     */
    SELF_REFERENCE("self-reference"),

    /** Dropped: sbomble maps relationships of this type, and holds none between these two components. */
    UNEXPLAINED("unexplained"),

    /** An end is a file or a snippet, which sbomble does not model. */
    UNREACHABLE_FILE("unreachable-file"),

    /** An end is the document, whose subject sbomble holds as the root of the SBOM and not as an edge. */
    UNREACHABLE_SUBJECT("unreachable-subject"),

    /**
     * An end is a service, or a reference the document does not declare. sbomble resolves such a
     * reference to a placeholder component and holds the edge; the reference implementation has no
     * component for it, so this is where the two readers disagree about what exists.
     */
    UNREACHABLE_PLACEHOLDER("unreachable-placeholder");

    private final String label;

    Treatment(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /** Whether sbomble holds nothing for a relationship treated this way. */
    public boolean dropped() {
        return this == UNMAPPED_TYPE || this == DISCARDED_NESTING || this == SELF_REFERENCE
                || this == UNEXPLAINED;
    }

    /** Whether this is an end the comparison cannot reach rather than something sbomble did. */
    public boolean unreachable() {
        return this == UNREACHABLE_FILE || this == UNREACHABLE_SUBJECT
                || this == UNREACHABLE_PLACEHOLDER;
    }
}
