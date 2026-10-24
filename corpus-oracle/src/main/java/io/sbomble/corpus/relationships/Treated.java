package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Document;

/**
 * One relationship a document states, and what became of it.
 *
 * <p>Judged once: {@link Reading#treatment} looks for an edge between every pair of ids the two ends
 * could be identified by, and the report asks what became of a relationship once per file it writes.</p>
 *
 * @param document     the document that states it
 * @param relationship the relationship, as the document states it
 * @param treatment    what sbomble did with it
 */
public record Treated(Document document, Stated relationship, Treatment treatment) {
}
