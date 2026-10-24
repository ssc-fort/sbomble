package io.sbomble.corpus.relationships;

/**
 * One relationship a document states, as the document states it.
 *
 * <p>The type is kept as the document wrote it, normalised only in case and separator, because which
 * types the corpus uses is one of the questions. For CycloneDX, which has no relationship types, the
 * field the relationship was written in stands for its type: {@code dependsOn}, {@code provides}, or
 * {@code components} for a nested component.</p>
 *
 * @param type the kind of relationship, as above
 * @param from the end the relationship is stated from
 * @param to   the end it is stated to
 */
public record Stated(String type, Endpoint from, Endpoint to) {
}
