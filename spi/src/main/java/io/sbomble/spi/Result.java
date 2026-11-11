/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.util.List;
import java.util.Objects;

/**
 * What an analysis found in an SBOM, and what it wants said about the run as a whole.
 *
 * @param summary what to say before the findings, e.g. "41 components checked, 12 flagged", or null if
 *                the analysis has nothing to say
 * @param findings what it found, in the order it wants them read. Empty if it found nothing
 *
 * @author jens dietrich
 */
public record Result(String summary, List<Finding> findings) {

    public Result {
        Objects.requireNonNull(findings, "a result has the findings, or none");
        findings = List.copyOf(findings);
    }
}
