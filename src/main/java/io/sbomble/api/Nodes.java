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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Converts domain model nodes into the maps that are serialised as the JSON returned by the API.
 *
 * @author jens dietrich
 */
public final class Nodes {

    public static final String TYPE_COMPONENT = "component";
    public static final String TYPE_DUPLICATED_COMPONENT = "duplicated-component";
    public static final String TYPE_VULNERABILITY = "vulnerability";
    public static final String TYPE_LICENSE = "license";

    private Nodes() {}

    /** The full representation of a component, as returned by the component details API. */
    public static Map<String,Object> component(Component component, Index index) {
        Component canonical = component.getCanonicalComponent();
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", canonical.getId());
        result.put("type", TYPE_COMPONENT);
        result.put("name", canonical.getName());
        result.put("version", canonical.getVersion());
        result.put("pseudoId", Boolean.valueOf(canonical.hasPseudoId()));
        result.put("properties", canonical.getProperties());

        List<Map<String,Object>> licenses = new ArrayList<>();
        for (License license : collectLicenses(canonical)) {
            licenses.add(licenseReference(license));
        }
        result.put("licenses", licenses);
        result.put("vulnerabilities", idsOfVulnerabilities(collectVulnerabilities(canonical)));

        List<Map<String,Object>> dependencies = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component dependency : canonical.getDependencies()) {
            Component target = dependency.getCanonicalComponent();
            if (seen.add(target.getId())) {
                dependencies.add(componentReference(target));
            }
        }
        result.put("dependencies", dependencies);
        result.put("dependents", new ArrayList<>(index.getDependents(canonical.getId())));

        result.put("duplicateCount", Integer.valueOf(canonical.getDuplicateCount()));
        List<Map<String,Object>> duplicates = new ArrayList<>();
        for (DuplicatedComponent duplicate : canonical.getDuplicates()) {
            Map<String,Object> entry = new LinkedHashMap<>();
            entry.put("type", TYPE_DUPLICATED_COMPONENT);
            entry.put("duplicateNumber", Integer.valueOf(duplicate.getDuplicateNumber()));
            entry.put("duplicateCount", Integer.valueOf(duplicate.getDuplicateCount()));
            entry.put("properties", duplicate.getProperties());
            duplicates.add(entry);
        }
        result.put("duplicates", duplicates);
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

    /** The full representation of a vulnerability, as returned by the vulnerability details API. */
    public static Map<String,Object> vulnerability(Vulnerability vulnerability) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", vulnerability.getId());
        result.put("type", TYPE_VULNERABILITY);
        result.put("pseudoId", Boolean.valueOf(vulnerability.hasPseudoId()));
        result.put("properties", vulnerability.getProperties());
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

    /** The full representation of a license, as returned by the license details API. */
    public static Map<String,Object> license(License license) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", license.getId());
        result.put("type", TYPE_LICENSE);
        result.put("name", license.getStringProperty(Component.NAME));
        result.put("properties", license.getProperties());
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
