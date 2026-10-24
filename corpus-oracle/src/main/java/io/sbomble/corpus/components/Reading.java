package io.sbomble.corpus.components;

import io.sbomble.corpus.Document;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What the two readers made of the components of one document.
 *
 * @param document the document both read
 * @param oracle   the components the reference implementation of its standard read, each as the ids it
 *                 could be identified by
 * @param sbomble  the ids of the components sbomble read
 */
public record Reading(Document document, List<Set<String>> oracle, Set<String> sbomble) {

    /** The components the reference implementation read and sbomble did not. */
    public List<Set<String>> missed() {
        List<Set<String>> missed = new ArrayList<>();
        for (Set<String> component : oracle) {
            if (!read(component)) {
                missed.add(component);
            }
        }
        return missed;
    }

    /** The components sbomble read and the reference implementation did not. */
    public Set<String> extra() {
        Set<String> extra = new LinkedHashSet<>(sbomble);
        for (Set<String> component : oracle) {
            extra.removeAll(component);
        }
        return extra;
    }

    /** Whether the two readers read the same components. */
    public boolean agrees() {
        return missed().isEmpty() && extra().isEmpty();
    }

    /** Whether sbomble read this component, under any of the ids it could be identified by. */
    private boolean read(Set<String> component) {
        for (String id : component) {
            if (sbomble.contains(id)) {
                return true;
            }
        }
        return false;
    }
}
