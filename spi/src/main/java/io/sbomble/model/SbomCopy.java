/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A copy of an {@link Sbom}, for an analysis to read. This is what an analysis is given.
 *
 * <p>The copy is deep. It copies every node that can be reached from the SBOM: the root, the imported
 * components, their dependencies, duplicates, licenses and vulnerabilities, and the components those
 * licenses and vulnerabilities name. It also copies the properties and the locations of each node and
 * the metadata, including the maps, lists and sets in them. Nothing in the copy refers to the server's
 * model, except the locations, which cannot be changed.</p>
 *
 * <p>The setters of this class throw {@link UnsupportedOperationException}. The nodes in it are plain
 * copies: their setters work, and change only the copy.</p>
 *
 * <p>The nodes of the copy are new objects. A node of the copy is not equal to the node it copies, because
 * nodes use identity for equality (see {@link Node}).</p>
 *
 * @author jens dietrich
 */
public final class SbomCopy extends Sbom {

    private boolean frozen = false;

    private SbomCopy(Sbom sbom) {
        super(sbom.getId(), sbom.getFormat(), sbom.getSpecVersion(), sbom.getSource());
    }

    /**
     * A copy of an SBOM.
     *
     * @param sbom the SBOM to copy, not null
     * @return the copy, or the SBOM itself if it is a copy already
     */
    public static SbomCopy of(Sbom sbom) {
        if (sbom == null) {
            throw new IllegalArgumentException("there is no SBOM to copy");
        }
        if (sbom instanceof SbomCopy copy) {
            return copy;
        }
        return new Copier(sbom).copy();
    }

    private void check() {
        if (frozen) {
            throw new UnsupportedOperationException("the SBOM given to an analysis is read-only");
        }
    }

    @Override
    public void setProperty(String key, Object value) {
        check();
        super.setProperty(key, value);
    }

    @Override
    public void setPropertyIfAbsent(String key, Object value) {
        check();
        super.setPropertyIfAbsent(key, value);
    }

    @Override
    public void removeProperty(String key) {
        check();
        super.removeProperty(key);
    }

    @Override
    public void setRoot(Component root) {
        check();
        super.setRoot(root);
    }

    @Override
    public void addImportedComponent(Component component) {
        check();
        super.addImportedComponent(component);
    }

    @Override
    public void addLocation(Location location) {
        check();
        super.addLocation(location);
    }

    @Override
    public String toString() {
        return "Sbom[" + getId() + "]";
    }

    /**
     * A copy of a value. Maps, lists and sets are copied with their order, and so are the maps, lists and
     * sets in them. Any other value is returned as it is: the parsers only store strings, numbers and
     * booleans besides those.
     */
    static Object copyValue(Object value) {
        if (value instanceof Map<?,?> map) {
            Map<Object,Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?,?> entry : map.entrySet()) {
                copy.put(entry.getKey(), copyValue(entry.getValue()));
            }
            return copy;
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object element : list) {
                copy.add(copyValue(element));
            }
            return copy;
        }
        if (value instanceof Set<?> set) {
            Set<Object> copy = new LinkedHashSet<>();
            for (Object element : set) {
                copy.add(copyValue(element));
            }
            return copy;
        }
        return value;
    }

    /**
     * Copies the properties and the locations of a node. A {@link Location} cannot be changed, so the
     * copy shares them with the original.
     */
    private static void copyNode(Node from, Node to) {
        for (Map.Entry<String,Object> property : from.getProperties().entrySet()) {
            to.setProperty(property.getKey(), copyValue(property.getValue()));
        }
        for (Location location : from.getLocations()) {
            to.addLocation(location);
        }
    }

    /** Builds the copy of one SBOM. */
    private static final class Copier {

        private final Sbom sbom;

        /** the components that can be reached, duplicates included, in the order they were found */
        private final Set<Component> reached = Collections.newSetFromMap(new IdentityHashMap<>());
        private final List<Component> order = new ArrayList<>();
        private final Deque<Component> work = new ArrayDeque<>();

        /** each node and its copy */
        private final Map<Component,Component> components = new IdentityHashMap<>();
        private final Map<License,License> licenses = new IdentityHashMap<>();
        private final Map<Vulnerability,Vulnerability> vulnerabilities = new IdentityHashMap<>();

        Copier(Sbom sbom) {
            this.sbom = sbom;
        }

        SbomCopy copy() {
            find();
            create();
            SbomCopy copy = new SbomCopy(sbom);
            fill(copy);
            copy.frozen = true;
            return copy;
        }

        /** Finds every component that can be reached from the SBOM, and their licenses and vulnerabilities. */
        private void find() {
            reach(sbom.getRoot());
            for (Component component : sbom.getImportedComponents()) {
                reach(component);
            }
            while (!work.isEmpty()) {
                Component component = work.removeFirst();
                if (component instanceof DuplicatedComponent duplicate) {
                    reach(duplicate.getOriginal());
                }
                for (DuplicatedComponent duplicate : component.getDuplicates()) {
                    reach(duplicate);
                }
                for (Dependency edge : component.getDependencyEdges()) {
                    reach(edge.target());
                }
                for (License license : component.getLicenses()) {
                    if (!licenses.containsKey(license)) {
                        licenses.put(license, new License(license.getId()));
                        license.getComponents().forEach(this::reach);
                    }
                }
                for (Vulnerability vulnerability : component.getVulnerabilities()) {
                    if (!vulnerabilities.containsKey(vulnerability)) {
                        vulnerabilities.put(vulnerability, new Vulnerability(vulnerability.getId()));
                        vulnerability.getAffectedComponents().forEach(this::reach);
                    }
                }
            }
        }

        private void reach(Component component) {
            if (component != null && reached.add(component)) {
                order.add(component);
                work.addLast(component);
            }
        }

        /**
         * Creates the copy of each component. The duplicates of a component are created after its copy, in
         * the order the component has them, so that each keeps its number.
         */
        private void create() {
            for (Component component : order) {
                if (!component.isDuplicate()) {
                    components.put(component, new Component(component.getId()));
                }
            }
            for (Component component : order) {
                if (component.isDuplicate()) {
                    continue;
                }
                Component original = components.get(component);
                for (DuplicatedComponent duplicate : component.getDuplicates()) {
                    components.put(duplicate, new DuplicatedComponent(original));
                }
            }
        }

        private void fill(SbomCopy copy) {
            // the components of a license and of a vulnerability first, in the order the original has
            // them: adding a license to a component below then finds the component already there
            for (Map.Entry<License,License> license : licenses.entrySet()) {
                copyNode(license.getKey(), license.getValue());
                for (Component component : license.getKey().getComponents()) {
                    license.getValue().addComponent(components.get(component));
                }
            }
            for (Map.Entry<Vulnerability,Vulnerability> vulnerability : vulnerabilities.entrySet()) {
                copyNode(vulnerability.getKey(), vulnerability.getValue());
                for (Component component : vulnerability.getKey().getAffectedComponents()) {
                    vulnerability.getValue().addAffectedComponent(components.get(component));
                }
            }
            for (Component component : order) {
                Component target = components.get(component);
                copyNode(component, target);
                target.setPlaceholder(component.isPlaceholder());
                for (Dependency edge : component.getDependencyEdges()) {
                    target.addDependency(components.get(edge.target()), edge.type());
                }
                for (License license : component.getLicenses()) {
                    target.addLicense(licenses.get(license));
                }
                if (!component.isDuplicate()) {
                    // a duplicate reads both of these from the component it duplicates
                    target.setTest(component.isTest());
                    for (Vulnerability vulnerability : component.getVulnerabilities()) {
                        target.addVulnerability(vulnerabilities.get(vulnerability));
                    }
                }
            }
            for (Map.Entry<String,Object> entry : sbom.getMetadata().getEntries().entrySet()) {
                copy.getMetadata().set(entry.getKey(), copyValue(entry.getValue()));
            }
            copyNode(sbom, copy);
            copy.setRoot(components.get(sbom.getRoot()));
            for (Component component : sbom.getImportedComponents()) {
                copy.addImportedComponent(components.get(component));
            }
        }
    }
}
