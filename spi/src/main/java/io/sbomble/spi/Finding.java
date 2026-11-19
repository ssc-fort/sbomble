/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Something an analysis found in an SBOM: a problem it is reporting, or a measurement it took.
 *
 * @param nodes the ids of the things this is about, as the API addresses them -- a component, a license
 *              or a vulnerability. The id of the SBOM ({@link io.sbomble.model.Sbom#getId()}) for a
 *              finding about the document, one for a finding about a single node, two for one about a
 *              pair, such as a license of one component conflicting with a license of another
 * @param kind what sort of finding this is, a short stable string the analysis chooses, e.g.
 *             <code>gpl-license</code>. Findings of one kind are counted and grouped together
 * @param description what was found, in one sentence
 * @param values what was measured, if anything, e.g. <code>{"behind": 3, "unit": "major"}</code>. A
 *               value is a string, a boolean or a number. Empty if nothing was measured
 * @param context a path of node ids in the domain model. The path starts at the root component and
 *                follows dependencies to the node the finding is about, e.g.
 *                <code>[root, a, b]</code> for a finding about <code>b</code>, a dependency of
 *                <code>a</code>. Empty for a finding about the document
 * @param severity how much it matters, or null for a measurement rather than a problem
 *
 * @author jens dietrich
 */
public record Finding(List<String> nodes, String kind, String description, Map<String,Object> values,
        List<String> context, Severity severity) {

    public Finding {
        Objects.requireNonNull(nodes, "a finding names the nodes it is about, or none");
        Objects.requireNonNull(kind, "a finding has a kind");
        Objects.requireNonNull(description, "a finding has a description");
        Objects.requireNonNull(values, "a finding has the values it measured, or none");
        Objects.requireNonNull(context, "a finding has the places it sits, or none");
        if (kind.isBlank()) {
            throw new IllegalArgumentException("a finding has a kind that is not blank");
        }
        for (String key : values.keySet()) {
            if (key == null) {
                throw new IllegalArgumentException("a value that was measured has a key");
            }
        }
        nodes = List.copyOf(nodes);
        values = new LinkedHashMap<>(values);
        context = List.copyOf(context);
    }

    /** What was measured. A copy, in the order the analysis gave it. */
    @Override
    public Map<String,Object> values() {
        return new LinkedHashMap<>(values);
    }
}
