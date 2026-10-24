package io.sbomble.corpus.relationships;

/**
 * One dependency relationship sbomble holds, by the ids sbomble gives the two components.
 *
 * @param from the component that depends
 * @param to   the component it depends on
 */
public record Edge(String from, String to) {
}
