/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The diagnostics reported while one document was imported, in the order they were reported.
 *
 * <p>A collector is closed once the import is complete, so that a diagnostic cannot be added to a
 * document that is already loaded and being read. What is collected before the close is everything the
 * import decided, including the rules that run over the whole graph once every component and edge is
 * imported.</p>
 *
 * <p>Instances are not thread safe. A collector belongs to one {@link DomainModel}, whose access is
 * synchronised by the service that owns it.</p>
 *
 * @author jens dietrich
 */
public final class Diagnostics {

    private final List<Diagnostic> diagnostics = new ArrayList<>();
    private boolean closed;

    /**
     * Records a diagnostic.
     *
     * @param diagnostic the diagnostic, ignored if null
     * @throws IllegalStateException if this collector is closed
     */
    public void report(Diagnostic diagnostic) {
        if (closed) {
            throw new IllegalStateException("the import is complete, this diagnostic is too late: "
                    + diagnostic);
        }
        if (diagnostic == null) {
            return;
        }
        diagnostics.add(diagnostic);
    }

    /** Every diagnostic reported, in the order it was reported. */
    public List<Diagnostic> getDiagnostics() {
        return Collections.unmodifiableList(diagnostics);
    }

    /**
     * How many diagnostics carry each code, in the order the codes were first reported.
     *
     * <p>The level is not part of the key, so a code reported at two levels is counted once. Grouping by
     * level, or by subject, is for the layer that presents the diagnostics.</p>
     */
    public Map<String,Integer> countByCode() {
        Map<String,Integer> counts = new LinkedHashMap<>();
        for (Diagnostic diagnostic : diagnostics) {
            counts.merge(diagnostic.getCode(), Integer.valueOf(1), (first, second) ->
                    Integer.valueOf(first.intValue() + second.intValue()));
        }
        return counts;
    }

    /** Whether this collector still accepts diagnostics. */
    public boolean isClosed() {
        return closed;
    }

    /** Accepts no further diagnostic. Closing a closed collector does nothing. */
    public void close() {
        closed = true;
    }
}
