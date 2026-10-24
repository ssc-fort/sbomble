package io.sbomble.corpus.licenses;

import java.util.Map;

/**
 * How much of the corpus writes something, and by what.
 *
 * @param occurrences times it is written
 * @param tools       how often each tool wrote it, the tool being what the document is named after
 */
public record Written(long occurrences, Map<String, Long> tools) {
}
