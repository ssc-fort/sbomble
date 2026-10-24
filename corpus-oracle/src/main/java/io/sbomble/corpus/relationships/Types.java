package io.sbomble.corpus.relationships;

import java.util.List;

/**
 * What sbomble does with a relationship of a given type.
 *
 * <p>The lists mirror {@code SpdxParser.FORWARD_RELATIONSHIPS} and its companion, which are private to
 * the parser and cannot be asked. A mirror is a second rule and can drift from the first; the
 * alternative is to ask the model which edges exist, which is what the comparison already does --
 * these functions only say what sbomble was trying to do, so that a missing edge can be told from a
 * type sbomble never maps.</p>
 */
public final class Types {

    /** The type a CycloneDX {@code dependsOn} entry is given, see {@link Stated}. */
    public static final String DEPENDS_ON_FIELD = "dependsOn";

    /** The type a CycloneDX {@code provides} entry is given, see {@link Stated}. */
    public static final String PROVIDES_FIELD = "provides";

    /** The type a CycloneDX nested component is given, see {@link Stated}. */
    public static final String NESTED_COMPONENT_FIELD = "components";

    /** The types sbomble turns into a dependency edge, in either direction. */
    private static final List<String> MAPPED = List.of(
            "DEPENDS_ON", "CONTAINS", "HAS_PREREQUISITE", "STATIC_LINK", "DYNAMIC_LINK",
            "DEPENDENCY_OF", "CONTAINED_BY", "PREREQUISITE_FOR", "BUILD_DEPENDENCY_OF",
            "DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF",
            "OPTIONAL_DEPENDENCY_OF", "PROVIDED_DEPENDENCY_OF", "OPTIONAL_COMPONENT_OF",
            DEPENDS_ON_FIELD, NESTED_COMPONENT_FIELD);

    /** The mapped types sbomble turns into an edge from the target to the source. */
    private static final List<String> INVERSE = List.of(
            "DEPENDENCY_OF", "CONTAINED_BY", "PREREQUISITE_FOR", "BUILD_DEPENDENCY_OF",
            "DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF",
            "OPTIONAL_DEPENDENCY_OF", "PROVIDED_DEPENDENCY_OF", "OPTIONAL_COMPONENT_OF");

    /** The mapped types that do not state a dependency: containment, and being optionally a part. */
    private static final List<String> NOT_DEPENDENCIES = List.of(
            "CONTAINS", "CONTAINED_BY", "OPTIONAL_COMPONENT_OF", NESTED_COMPONENT_FIELD);

    private Types() {
    }

    /** Whether sbomble turns a relationship of this type into a dependency edge. */
    public static boolean mapped(String type) {
        return MAPPED.contains(type);
    }

    /** Whether a relationship of this type states that one component depends on the other. */
    public static boolean dependency(String type) {
        return !NOT_DEPENDENCIES.contains(type);
    }

    /**
     * Whether a relationship of this type states a dependency and sbomble maps it, which is what makes
     * it evidence that the tool that wrote it has a dependency vocabulary in use.
     */
    public static boolean statesADependency(String type) {
        return mapped(type) && dependency(type);
    }

    /**
     * Whether sbomble reads a relationship of this type backwards, i.e. the edge it holds runs from the
     * target of the relationship to its source. A type it does not map has no direction either.
     */
    public static boolean inverse(String type) {
        return INVERSE.contains(type);
    }
}
