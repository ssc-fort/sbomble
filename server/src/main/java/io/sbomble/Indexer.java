/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Index;
import io.sbomble.model.License;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Traverses the domain model and builds the central index: components (excluding duplicated components),
 * vulnerabilities and licenses, each indexed by id.
 *
 * <p>Traversal starts at the roots of the imported SBOMs and follows dependency relationships. Nodes that
 * are registered in the model but cannot be reached from any root are added to the index as well, this is
 * reported at the info level as it indicates an SBOM the parser could not fully connect.</p>
 *
 * @author jens dietrich
 */
public class Indexer {

    /** The logger used by the indexing module. */
    public static final Logger LOGGER = LoggerFactory.getLogger(Indexer.class);

    /** Builds the complete index of a domain model. */
    public Index index(DomainModel model) {
        long start = System.currentTimeMillis();
        Index index = new Index(indexComponents(model), indexVulnerabilities(model), indexLicenses(model),
                indexDuplicatedComponents(model), indexDependents(model));
        LOGGER.info("indexed {} components, {} duplicated components, {} vulnerabilities and {} licenses in {}ms",
                new Object[] {
                    Integer.valueOf(index.getComponents().size()),
                    Integer.valueOf(model.getDuplicatedComponents().size()),
                    Integer.valueOf(index.getVulnerabilities().size()),
                    Integer.valueOf(index.getLicenses().size()),
                    Long.valueOf(System.currentTimeMillis() - start)});
        return index;
    }

    /** Indexes the components of a domain model by id. Duplicated components are not part of this index. */
    public Map<String,Component> indexComponents(DomainModel model) {
        Map<String,Component> index = new LinkedHashMap<>();
        for (Component component : traverse(model)) {
            Component canonical = component.getCanonicalComponent();
            index.put(canonical.getId(), canonical);
        }
        int unreachable = 0;
        for (Map.Entry<String,Component> entry : model.getComponents().entrySet()) {
            if (!index.containsKey(entry.getKey())) {
                index.put(entry.getKey(), entry.getValue());
                unreachable++;
            }
        }
        if (unreachable > 0) {
            LOGGER.info("{} components are not reachable from the root of the SBOM", Integer.valueOf(unreachable));
        }
        return index;
    }

    /** Indexes the vulnerabilities of a domain model by id. */
    public Map<String,Vulnerability> indexVulnerabilities(DomainModel model) {
        Map<String,Vulnerability> index = new LinkedHashMap<>();
        for (Component component : allComponents(model)) {
            for (Vulnerability vulnerability : component.getVulnerabilities()) {
                index.put(vulnerability.getId(), vulnerability);
            }
        }
        for (Map.Entry<String,Vulnerability> entry : model.getVulnerabilities().entrySet()) {
            index.putIfAbsent(entry.getKey(), entry.getValue());
        }
        return index;
    }

    /** Indexes the licenses of a domain model by id, i.e. by license short name. */
    public Map<String,License> indexLicenses(DomainModel model) {
        Map<String,License> index = new LinkedHashMap<>();
        for (Component component : allComponents(model)) {
            for (License license : component.getLicenses()) {
                index.put(license.getId(), license);
            }
        }
        for (Map.Entry<String,License> entry : model.getLicenses().entrySet()) {
            index.putIfAbsent(entry.getKey(), entry.getValue());
        }
        return index;
    }

    /** Indexes the duplicated components by the id they share with the component they duplicate. */
    public Map<String,List<DuplicatedComponent>> indexDuplicatedComponents(DomainModel model) {
        Map<String,List<DuplicatedComponent>> index = new LinkedHashMap<>();
        for (DuplicatedComponent duplicate : model.getDuplicatedComponents()) {
            List<DuplicatedComponent> duplicates = index.get(duplicate.getId());
            if (duplicates == null) {
                duplicates = new ArrayList<>();
                index.put(duplicate.getId(), duplicates);
            }
            duplicates.add(duplicate);
        }
        return index;
    }

    /** Indexes, for each component id, the ids of the components that directly depend on it. */
    public Map<String,Set<String>> indexDependents(DomainModel model) {
        Map<String,Set<String>> index = new LinkedHashMap<>();
        for (Component component : allComponents(model)) {
            String dependentId = component.getCanonicalComponent().getId();
            for (Component dependency : component.getDependencies()) {
                String dependencyId = dependency.getCanonicalComponent().getId();
                if (dependencyId.equals(dependentId)) {
                    continue;
                }
                Set<String> dependents = index.get(dependencyId);
                if (dependents == null) {
                    dependents = new LinkedHashSet<>();
                    index.put(dependencyId, dependents);
                }
                dependents.add(dependentId);
            }
        }
        return index;
    }

    /**
     * The component nodes that can be reached by following the dependency relationships from the root of
     * the imported SBOM. Includes duplicated components, and each node exactly once, in the order in which
     * the traversal encountered them.
     */
    public List<Component> traverse(DomainModel model) {
        List<Component> result = new ArrayList<>();
        Set<Component> visited = new HashSet<>();
        Sbom sbom = model.getSbom();
        if (sbom != null) {
            collect(sbom.getRoot(), visited, result);
        }
        return result;
    }

    /** All component nodes of the model, whether they are reachable from a root or not. */
    public List<Component> allComponents(DomainModel model) {
        List<Component> result = new ArrayList<>();
        Set<Component> visited = new HashSet<>();
        Sbom sbom = model.getSbom();
        if (sbom != null) {
            collect(sbom.getRoot(), visited, result);
        }
        for (Component component : model.getComponents().values()) {
            collect(component, visited, result);
        }
        for (DuplicatedComponent duplicate : model.getDuplicatedComponents()) {
            collect(duplicate, visited, result);
        }
        return result;
    }

    private void collect(Component component, Set<Component> visited, List<Component> result) {
        if (component == null || !visited.add(component)) {
            return;
        }
        result.add(component);
        for (Component dependency : component.getDependencies()) {
            collect(dependency, visited, result);
        }
    }
}
