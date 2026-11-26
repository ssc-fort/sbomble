package org.sscfort.functmapping.classifier;

import java.util.Objects;

/** Callsite facts retained separately from their human-readable explanation. Optional locations are null. */
public record CallsiteEvidence(String language, String api, String caller, String entry,
        Integer line, Integer column, Integer instruction, String kind, String apiDescriptor,
        String callerDescriptor, String sourceCallee, String detail, String limitations) {
    public CallsiteEvidence {
        Objects.requireNonNull(language, "language");
        Objects.requireNonNull(api, "api");
        Objects.requireNonNull(caller, "caller");
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(detail, "detail");
    }
}
