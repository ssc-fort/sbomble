/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The central index of the domain model: components (excluding duplicated components), vulnerabilities
 * and licenses, all indexed by id. The index is computed by <code>io.sbomble.Indexer</code>.
 *
 * @author jens dietrich
 */
public class Index {

    private final Map<String,Component> components;
    private final Map<String,Vulnerability> vulnerabilities;
    private final Map<String,License> licenses;
    private final Map<String,List<DuplicatedComponent>> duplicatedComponents;
    private final Map<String,Set<String>> dependents;

    public Index(Map<String,Component> components,
                 Map<String,Vulnerability> vulnerabilities,
                 Map<String,License> licenses,
                 Map<String,List<DuplicatedComponent>> duplicatedComponents,
                 Map<String,Set<String>> dependents) {
        this.components = Collections.unmodifiableMap(components);
        this.vulnerabilities = Collections.unmodifiableMap(vulnerabilities);
        this.licenses = Collections.unmodifiableMap(licenses);
        this.duplicatedComponents = Collections.unmodifiableMap(duplicatedComponents);
        this.dependents = Collections.unmodifiableMap(dependents);
    }

    public Map<String,Component> getComponents() {
        return components;
    }

    public Map<String,Vulnerability> getVulnerabilities() {
        return vulnerabilities;
    }

    public Map<String,License> getLicenses() {
        return licenses;
    }

    /** The duplicates of a component, indexed by the id shared by a component and its duplicates. */
    public Map<String,List<DuplicatedComponent>> getDuplicatedComponents() {
        return duplicatedComponents;
    }

    /** The ids of the components that directly depend on the component with a given id. */
    public Map<String,Set<String>> getDependents() {
        return dependents;
    }

    public Component getComponent(String id) {
        return components.get(id);
    }

    public Vulnerability getVulnerability(String id) {
        return vulnerabilities.get(id);
    }

    public License getLicense(String id) {
        return licenses.get(id);
    }

    public Set<String> getDependents(String id) {
        Set<String> result = dependents.get(id);
        return result == null ? Collections.<String>emptySet() : result;
    }

    public List<DuplicatedComponent> getDuplicates(String id) {
        List<DuplicatedComponent> result = duplicatedComponents.get(id);
        return result == null ? Collections.<DuplicatedComponent>emptyList() : result;
    }
}
