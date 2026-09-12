/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * A license. The id of a license is its short name, maintained in a global dictionary
 * (see {@link LicenseDictionary}), such as "MIT" or "Apache-2.0".
 *
 * @author jens dietrich
 */
public class License extends Node {

    private final Set<Component> components = new LinkedHashSet<>();

    public License(String id) {
        super(id);
    }

    /** The components this license was attached to. Maintained as the inverse of {@link Component#getLicenses()}. */
    public Set<Component> getComponents() {
        return Collections.unmodifiableSet(components);
    }

    final void addComponent(Component component) {
        if (component != null) {
            components.add(component);
        }
    }
}
