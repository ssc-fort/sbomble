package io.sbomble.corpus.licenses;

import java.util.List;

/**
 * One license value of the corpus, as the report writes it.
 *
 * @param value    the value as the document wrote it
 * @param written  how much of the corpus writes it, and by what
 * @param bucket   what became of it
 * @param licenses the licenses sbomble reads it as
 */
public record Row(LicenseValue value, Written written, Bucket bucket, List<String> licenses) {

    public long occurrences() {
        return written.occurrences();
    }
}
