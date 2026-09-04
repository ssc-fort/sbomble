/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import io.sbomble.model.Component;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.Index;
import io.sbomble.model.License;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import io.sbomble.spi.DataProvider;
import io.sbomble.spi.Services;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Converts domain model nodes into the maps that are serialised as the JSON returned by the API.
 *
 * <p>The identity of a node, its relationships and its counts are taken from the model. Its properties
 * are not: they are collected from the data providers and passed in, see {@link NodeProperties}.</p>
 *
 * @author jens dietrich
 */
public final class Nodes {

    public static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(Nodes.class);

    public static final String TYPE_COMPONENT = "component";
    public static final String TYPE_DUPLICATED_COMPONENT = "duplicated-component";
    public static final String TYPE_VULNERABILITY = "vulnerability";
    public static final String TYPE_LICENSE = "license";

    private Nodes() {}

    /**
     * The full representation of a component, as returned by the component details API.
     *
     * @param properties what the data providers answered about this component, by provider id, see
     *                   {@link NodeProperties}. The properties the document records are the answer of the
     *                   provider <code>sbom</code> and are not read off the component here.
     */
    public static Map<String,Object> component(Component component, Index index,
                                               Map<String,Object> properties) {
        Component canonical = component.getCanonicalComponent();
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", canonical.getId());
        result.put("type", TYPE_COMPONENT);
        result.put("name", canonical.getName());
        result.put("version", canonical.getVersion());
        result.put("pseudoId", Boolean.valueOf(canonical.hasPseudoId()));
        result.put("properties", properties);

        List<Map<String,Object>> licenses = new ArrayList<>();
        for (License license : collectLicenses(canonical)) {
            licenses.add(licenseReference(license));
        }
        result.put("licenses", licenses);
        result.put("vulnerabilities", idsOfVulnerabilities(collectVulnerabilities(canonical)));

        // the components this one is related to are referenced by their id, the details of a related
        // component are what the component API returns for that id
        List<String> dependencies = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component dependency : canonical.getDependencies()) {
            Component target = dependency.getCanonicalComponent();
            if (seen.add(target.getId())) {
                dependencies.add(target.getId());
            }
        }
        result.put("dependencies", dependencies);
        result.put("dependents", new ArrayList<>(index.getDependents(canonical.getId())));

        // how often the document lists this component. The duplicates themselves are not listed here:
        // they share the id of the component they duplicate, so the count is all there is to say. The
        // tree API reports them with their properties, in the place the document put them.
        result.put("duplicateCount", Integer.valueOf(canonical.getDuplicateCount()));
        return result;
    }

    /** A short reference to a component, used where components occur in the details of another node. */
    public static Map<String,Object> componentReference(Component component) {
        Component canonical = component.getCanonicalComponent();
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", canonical.getId());
        result.put("name", canonical.getName());
        result.put("version", canonical.getVersion());
        return result;
    }

    public static Map<String,Object> licenseReference(License license) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", license.getId());
        result.put("name", license.getStringProperty(Component.NAME));
        return result;
    }

    /**
     * The full representation of a vulnerability, as returned by the vulnerability details API.
     *
     * @param properties what the data providers answered about this vulnerability, by provider id, see
     *                   {@link NodeProperties}
     */
    public static Map<String,Object> vulnerability(Vulnerability vulnerability,
                                                   Map<String,Object> properties) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", vulnerability.getId());
        result.put("type", TYPE_VULNERABILITY);
        result.put("pseudoId", Boolean.valueOf(vulnerability.hasPseudoId()));
        result.put("properties", properties);
        List<Map<String,Object>> affected = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component component : vulnerability.getAffectedComponents()) {
            Component canonical = component.getCanonicalComponent();
            if (seen.add(canonical.getId())) {
                affected.add(componentReference(canonical));
            }
        }
        result.put("affectedComponents", affected);
        return result;
    }

    /**
     * The full representation of a license, as returned by the license details API.
     *
     * @param properties what the data providers answered about this license, by provider id, see
     *                   {@link NodeProperties}
     */
    public static Map<String,Object> license(License license, Map<String,Object> properties) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", license.getId());
        result.put("type", TYPE_LICENSE);
        result.put("name", license.getStringProperty(Component.NAME));
        result.put("properties", properties);
        List<Map<String,Object>> components = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component component : license.getComponents()) {
            Component canonical = component.getCanonicalComponent();
            if (seen.add(canonical.getId())) {
                components.add(componentReference(canonical));
            }
        }
        result.put("components", components);
        return result;
    }

    /** The metadata of an imported SBOM document. */
    /** The number of components of an SBOM that are test dependencies, see Component.isTest(). */
    private static int testComponents(Sbom sbom) {
        int count = 0;
        for (Component component : sbom.getImportedComponents()) {
            if (!component.isDuplicate() && component.isTest()) {
                count++;
            }
        }
        return count;
    }

    public static Map<String,Object> sbom(Sbom sbom) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", sbom.getId());
        result.put("format", sbom.getFormat());
        result.put("specVersion", sbom.getSpecVersion());
        result.put("source", sbom.getSource());
        result.put("componentCount", Integer.valueOf(sbom.getImportedComponents().size()));
        // how many of them are test dependencies, so that a client can offer to leave them out
        result.put("testComponentCount", Integer.valueOf(testComponents(sbom)));
        if (sbom.getRoot() != null) {
            result.put("root", componentReference(sbom.getRoot()));
        }
        // what the document says about itself is served by the metadata API
        return result;
    }

    /**
     * The description of a data provider, as returned by the services API: the name it is shown under,
     * what it says about itself, and the kinds of node it answers about.
     *
     * <p>A provider is what a client sees under one id, which can be more than one implementation class:
     * the providers of <code>io.sbomble.spi.sbom</code> are three classes, one per kind of node, that all
     * report the id <code>sbom</code> and are one provider to a client. They are described here as one,
     * with <code>kinds</code> holding every kind the group answers about. The name and the description
     * are those of the first of them -- classes that share an id are one provider and are expected to
     * agree on both, and it is logged if they do not.</p>
     *
     * @param group the providers that report the same id, in the order they were loaded, never empty
     */
    public static Map<String,Object> service(List<DataProvider> group) {
        DataProvider first = group.get(0);
        List<String> kinds = new ArrayList<>();
        for (DataProvider provider : group) {
            if (!first.name().equals(provider.name()) || !first.about().equals(provider.about())) {
                LOGGER.error("the data providers {} and {} share the id {} but describe themselves "
                        + "differently, the description of {} is used",
                        first.getClass().getName(), provider.getClass().getName(), first.id(),
                        first.getClass().getName());
            }
            for (String kind : Services.kinds(provider)) {
                if (!kinds.contains(kind)) {
                    kinds.add(kind);
                }
            }
        }
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("name", first.name());
        result.put("about", first.about());
        result.put("kinds", kinds);
        return result;
    }

    /** The licenses of a component, including the licenses recorded for its duplicates. */
    public static Set<License> collectLicenses(Component component) {
        Set<License> licenses = new LinkedHashSet<>(component.getLicenses());
        for (DuplicatedComponent duplicate : component.getDuplicates()) {
            licenses.addAll(duplicate.getLicenses());
        }
        return licenses;
    }

    /**
     * The vulnerabilities of a component. Vulnerabilities are attached to components only, also when the
     * SBOM recorded them for a duplicated entry, so this is simply the component's own set.
     */
    public static Set<Vulnerability> collectVulnerabilities(Component component) {
        return component.getCanonicalComponent().getVulnerabilities();
    }

    public static List<String> idsOfVulnerabilities(Set<Vulnerability> vulnerabilities) {
        List<String> ids = new ArrayList<>();
        for (Vulnerability vulnerability : vulnerabilities) {
            ids.add(vulnerability.getId());
        }
        return ids;
    }

    public static List<String> idsOfLicenses(Set<License> licenses) {
        List<String> ids = new ArrayList<>();
        for (License license : licenses) {
            ids.add(license.getId());
        }
        return ids;
    }
}
