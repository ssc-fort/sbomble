package org.sscfort.functmapping.classifier.internal;

import org.sscfort.functmapping.classifier.FunctionalityMapping;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.Set;

/** Shared immutable, deterministic result ordering. */
public final class Findings {
    private Findings() {}

    public static Set<FunctionalityMapping> ordered(Set<FunctionalityMapping> findings) {
        var sorted = findings.stream().sorted(Comparator.comparing((FunctionalityMapping f) -> f.category().label())
                .thenComparing(FunctionalityMapping::reason)).toList();
        return Collections.unmodifiableSet(new LinkedHashSet<>(sorted));
    }
}
