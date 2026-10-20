/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.corpus;

/**
 * What one reader made of one document. A Verdict is one of {@link Accepted} or {@link Rejected}: a
 * reader that threw, however it threw, rejected the document.
 */
public interface Verdict {

    /** Whether the document was read. */
    boolean accepted();
}
