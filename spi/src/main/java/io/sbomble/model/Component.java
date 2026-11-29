/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * A component of an SBOM. The root of an SBOM (the program the SBOM is for) is a component as well.
 *
 * <p>The id of a component is its purl where available, otherwise its CPE, otherwise a generated id.</p>
 *
 * @author jens dietrich
 */
public class Component extends Node {

    /** Property key used for the name of a component. */
    public static final String NAME = "name";
    /** Property key used for the version of a component. */
    public static final String VERSION = "version";

    /** direct dependencies only, a pair may appear once per kind the document stated */
    private final List<Dependency> dependencies = new ArrayList<>();
    /** the distinct targets of {@link #dependencies}, in the order they were first recorded */
    private final List<Component> targets = new ArrayList<>();
    private final Set<Component> targeted = new LinkedHashSet<>();
    private final Set<Vulnerability> vulnerabilities = new LinkedHashSet<>();
    private final Set<License> licenses = new LinkedHashSet<>();
    private final List<DuplicatedComponent> duplicates = new ArrayList<>();
    private boolean placeholder = false;
    private boolean test = false;

    public Component(String id) {
        super(id);
    }

    public String getName() {
        return getStringProperty(NAME);
    }

    public String getVersion() {
        return getStringProperty(VERSION);
    }

    /**
     * Whether this component is only used to build or to test the program, and is not part of what is
     * shipped. False unless something says otherwise, see {@link Scopes} for the rules that set it: what
     * the document records, a lookup list of test frameworks, and what can only be reached through those.
     */
    public boolean isTest() {
        return test;
    }

    public void setTest(boolean test) {
        this.test = test;
    }

    /** The direct dependencies of this component, each one once. */
    public List<Component> getDependencies() {
        return Collections.unmodifiableList(targets);
    }

    /**
     * The direct dependencies of this component with the kind each document stated. A dependency appears
     * once per kind stated for it.
     */
    public List<Dependency> getDependencyEdges() {
        return Collections.unmodifiableList(dependencies);
    }

    /**
     * The vulnerabilities affecting this component. Always empty for a {@link DuplicatedComponent}:
     * vulnerabilities are only ever attached to components.
     */
    public Set<Vulnerability> getVulnerabilities() {
        return Collections.unmodifiableSet(vulnerabilities);
    }

    public Set<License> getLicenses() {
        return Collections.unmodifiableSet(licenses);
    }

    /** Adds a direct dependency of an unstated kind. */
    public void addDependency(Component dependency) {
        addDependency(dependency, Dependency.UNSPECIFIED);
    }

    /**
     * Adds a direct dependency of the kind the document stated. Self references and an edge already
     * recorded with the same kind are ignored; a stated kind replaces an {@link Dependency#UNSPECIFIED}
     * one, so a document that states two kinds for one dependency records both.
     */
    public void addDependency(Component dependency, String type) {
        if (dependency == null || dependency == this) {
            return;
        }
        Dependency edge = new Dependency(dependency, type);
        for (int i = 0; i < dependencies.size(); i++) {
            Dependency existing = dependencies.get(i);
            if (existing.target() != dependency) {
                continue;
            }
            if (existing.type().equals(edge.type())) {
                return;
            }
            if (Dependency.UNSPECIFIED.equals(existing.type())) {
                dependencies.set(i, edge);
                return;
            }
            if (Dependency.UNSPECIFIED.equals(edge.type())) {
                return;
            }
        }
        dependencies.add(edge);
        if (targeted.add(dependency)) {
            targets.add(dependency);
        }
    }

    public void addVulnerability(Vulnerability vulnerability) {
        if (vulnerability == null) {
            return;
        }
        vulnerabilities.add(vulnerability);
        vulnerability.addAffectedComponent(this);
    }

    public void addLicense(License license) {
        if (license == null) {
            return;
        }
        licenses.add(license);
        license.addComponent(this);
    }

    /** The duplicates of this component, i.e. further occurrences of components with the same id. */
    public List<DuplicatedComponent> getDuplicates() {
        return Collections.unmodifiableList(duplicates);
    }

    final void registerDuplicate(DuplicatedComponent duplicate) {
        duplicates.add(duplicate);
    }

    /**
     * The number of occurrences of components with this id, i.e. this component plus its duplicates.
     * Always greater than the duplicate number of any of its duplicates.
     */
    public int getDuplicateCount() {
        return duplicates.size() + 1;
    }

    public boolean isDuplicate() {
        return false;
    }

    /**
     * True if this component was created to resolve a reference (such as a dependency relationship) to an
     * id that was not declared as a component in any SBOM imported so far. Placeholders are filled in --
     * and not duplicated -- when a component with this id is imported later.
     */
    public boolean isPlaceholder() {
        return placeholder;
    }

    public void setPlaceholder(boolean placeholder) {
        this.placeholder = placeholder;
    }

    /** The component that represents this id in the index -- for a duplicate this is the original. */
    public Component getCanonicalComponent() {
        return this;
    }

    /**
     * Every place the document declares a component with this id: the lines of this component, and the
     * lines of each of its duplicates, sorted by the line they start on.
     *
     * <p>A duplicate is a further entry for an id the document already used, so the entries are what
     * there is to look at when the question is why a component occurs more than once. All of them are
     * reported here, whichever entry this is called on -- a duplicate answers for the component it
     * duplicates, the way it does everywhere else.</p>
     */
    public List<Location> getEntryLocations() {
        Component canonical = getCanonicalComponent();
        List<Location> all = new ArrayList<>(canonical.getLocations());
        for (DuplicatedComponent duplicate : canonical.getDuplicates()) {
            for (Location location : duplicate.getLocations()) {
                if (!all.contains(location)) {
                    all.add(location);
                }
            }
        }
        return Location.sorted(all);
    }
}
