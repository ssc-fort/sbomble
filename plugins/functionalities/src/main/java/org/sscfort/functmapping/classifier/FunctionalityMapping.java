package org.sscfort.functmapping.classifier;

import java.util.Objects;

/** A category, its original Markdown explanation, and optional structured callsite facts. */
public record FunctionalityMapping(FunctionalityCategory category, String reason, CallsiteEvidence callsite) {
    /** Retains source compatibility for callers that supply only a reason. */
    public FunctionalityMapping(FunctionalityCategory category, String reason) {
        this(category, reason, null);
    }

    public FunctionalityMapping {
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(reason, "reason");
        if (reason.isBlank()) {
            throw new IllegalArgumentException("A mapping must explain its evidence");
        }
    }
}
