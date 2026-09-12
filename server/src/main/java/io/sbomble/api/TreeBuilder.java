/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import io.sbomble.model.Component;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.License;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the JSON tree returned by the dependency tree API.
 *
 * <p>The tree is a projection of the dependency graph: a component that occurs several times in the graph
 * occurs several times in the tree. Since this can make the tree very large, a component is expanded only
 * the first time it is encountered by default -- further occurrences are reported as nodes with
 * <code>"expanded": false</code>, the client can request their details via the component details API.
 * With {@link Expansion#FULL} every occurrence is expanded, bounded by a maximum number of nodes.</p>
 *
 * <p>Cycles in the dependency graph are always broken: a component that is its own (transitive)
 * dependency is reported as a node with <code>"circular": true</code>.</p>
 *
 * @author jens dietrich
 */
public class TreeBuilder {

    /** How often a component that occurs several times in the graph is expanded. */
    public enum Expansion {
        /** expand a component the first time it occurs, then reference it (the default) */
        FIRST,
        /** expand every occurrence, bounded by the maximum number of nodes */
        FULL
    }

    private final Expansion expansion;
    private final boolean includeProperties;
    private final int maxNodes;

    private final Map<Component,Boolean> expanded = new IdentityHashMap<>();
    private final Map<Component,Boolean> path = new IdentityHashMap<>();
    private int nodes = 0;
    private boolean truncated = false;

    public TreeBuilder(Expansion expansion, boolean includeProperties, int maxNodes) {
        this.expansion = expansion == null ? Expansion.FIRST : expansion;
        this.includeProperties = includeProperties;
        this.maxNodes = maxNodes <= 0 ? Integer.MAX_VALUE : maxNodes;
    }

    /** True if the tree was cut short because the maximum number of nodes was reached. */
    public boolean isTruncated() {
        return truncated;
    }

    /** The number of nodes of the tree that was built last. */
    public int getNodeCount() {
        return nodes;
    }

    /**
     * Builds the tree of an SBOM. The root of the tree is the node that represents the program the SBOM is
     * for, the metadata of the SBOM document is attached to it.
     */
    public Map<String,Object> build(Sbom sbom) {
        nodes = 0;
        truncated = false;
        expanded.clear();
        path.clear();
        Map<String,Object> root = node(sbom.getRoot());
        Map<String,Object> tree = new LinkedHashMap<>();
        // the top level object is the root node, the metadata of the document is attached to it
        tree.put("sbom", Nodes.sbom(sbom));
        tree.put("nodeCount", Integer.valueOf(nodes));
        tree.put("expansion", expansion.name().toLowerCase(java.util.Locale.ROOT));
        if (truncated) {
            tree.put("truncated", Boolean.TRUE);
        }
        tree.putAll(root);
        return tree;
    }

    private Map<String,Object> node(Component component) {
        Map<String,Object> node = new LinkedHashMap<>();
        if (component == null) {
            return node;
        }
        nodes++;
        Component canonical = component.getCanonicalComponent();
        node.put("id", component.getId());
        node.put("type", component.isDuplicate() ? Nodes.TYPE_DUPLICATED_COMPONENT : Nodes.TYPE_COMPONENT);
        node.put("name", component.getName() != null ? component.getName() : canonical.getName());
        node.put("version", component.getVersion() != null ? component.getVersion() : canonical.getVersion());
        if (component.isDuplicate()) {
            DuplicatedComponent duplicate = (DuplicatedComponent) component;
            node.put("duplicateNumber", Integer.valueOf(duplicate.getDuplicateNumber()));
        }
        if (canonical.getDuplicateCount() > 1) {
            node.put("duplicateCount", Integer.valueOf(canonical.getDuplicateCount()));
        }
        node.put("licenses", Nodes.idsOfLicenses(licensesOf(component)));
        node.put("vulnerabilities", Nodes.idsOfVulnerabilities(vulnerabilitiesOf(component)));
        if (includeProperties) {
            node.put("properties", component.getProperties());
        }

        List<Component> dependencies = component.getDependencies();
        node.put("dependencyCount", Integer.valueOf(dependencies.size()));
        if (dependencies.isEmpty()) {
            return node;
        }
        if (Boolean.TRUE.equals(path.get(component))) {
            // the component is its own transitive dependency
            node.put("circular", Boolean.TRUE);
            return node;
        }
        if (expansion == Expansion.FIRST && Boolean.TRUE.equals(expanded.get(component))) {
            node.put("expanded", Boolean.FALSE);
            return node;
        }
        if (nodes >= maxNodes) {
            truncated = true;
            node.put("truncated", Boolean.TRUE);
            return node;
        }
        expanded.put(component, Boolean.TRUE);
        path.put(component, Boolean.TRUE);
        List<Map<String,Object>> children = new ArrayList<>();
        for (Component dependency : dependencies) {
            children.add(node(dependency));
        }
        path.remove(component);
        node.put("dependencies", children);
        return node;
    }

    /** The licenses declared for this entry, falling back to the component it duplicates. */
    private Set<License> licensesOf(Component component) {
        return component.getLicenses().isEmpty()
               ? component.getCanonicalComponent().getLicenses()
               : component.getLicenses();
    }

    /**
     * The vulnerabilities of this node. Vulnerabilities are reachable from components only, so a node for
     * a duplicated component reports none -- they are on the component it duplicates.
     */
    private Set<Vulnerability> vulnerabilitiesOf(Component component) {
        return component.getVulnerabilities();
    }
}
