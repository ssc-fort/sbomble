/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

/**
 * A dependency edge: the component depended on, and the kind of dependency the document stated.
 *
 * <p>The kind reads from the dependent component to the target, so it is not always a name the document
 * used: a parser flips an inverse SPDX relationship. Any string is a kind.</p>
 *
 * @param target the component that is depended on
 * @param type the kind of dependency
 *
 * @author jens dietrich
 */
public record Dependency(Component target, String type) {

    /** the document stated an edge without a kind */
    public static final String UNSPECIFIED = "UNSPECIFIED";

    public static final String DEPENDS_ON = "DEPENDS_ON";

    public static final String CONTAINS = "CONTAINS";

    public static final String PREREQUISITE = "PREREQUISITE";

    public static final String STATIC_LINK = "STATIC_LINK";

    public static final String DYNAMIC_LINK = "DYNAMIC_LINK";

    public static final String BUILD = "BUILD";

    public static final String DEV = "DEV";

    public static final String TEST = "TEST";

    public static final String RUNTIME = "RUNTIME";

    public static final String OPTIONAL = "OPTIONAL";

    public static final String OPTIONAL_CONTAINS = "OPTIONAL_CONTAINS";

    public static final String PROVIDED = "PROVIDED";

    public Dependency {
        if (target == null) {
            throw new IllegalArgumentException("a dependency needs a target");
        }
        if (type == null || type.isBlank()) {
            type = UNSPECIFIED;
        }
    }
}
