/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import io.sbomble.model.Component;
import io.sbomble.model.DuplicatedComponent;
import io.sbomble.model.License;
import io.sbomble.model.Location;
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
 * <p>Where a node was defined in the SBOM source document is part of what it is and is served with the
 * id and the type: <code>location</code> is the first place the document defines it, and
 * <code>locations</code> every place, present when there is more than one. A component is located by
 * every entry the document has for its id -- its own and those of its duplicates -- because a duplicate
 * is a further entry for the same id and the entries are what tells them apart. Both are absent for a
 * node no location is known for. This is not what the document says, it is where the document says it,
 * so it is not an answer of a data provider, see <code>io.sbomble.spi.sbom</code>.</p>
 *
 * <p>A node is served as what it is and what the data providers answered about it, nothing else: the
 * fields and the relationships that used to be built here are what the provider that reads the SBOM
 * answers, see <code>io.sbomble.spi.sbom</code>. What is left here is the envelope, the short references
 * one node makes to another, and the listings.</p>
 *
 * @author jens dietrich
 */
public final class Nodes {

    public static final String TYPE_COMPONENT = "component";
    public static final String TYPE_DUPLICATED_COMPONENT = "duplicated-component";
    public static final String TYPE_VULNERABILITY = "vulnerability";
    public static final String TYPE_LICENSE = "license";

    private Nodes() {}

    /**
     * The representation of a component, as returned by the component details API: what the node is, and
     * what the data providers answered about it.
     *
     * <p>Nothing else is here. What the component is called, what it depends on, which licenses it is
     * under -- all of that is what a provider says about it, and the provider that reads it off the SBOM
     * is one provider among them, see <code>io.sbomble.spi.sbom</code>.</p>
     *
     * @param properties what the data providers answered, by provider id, see {@link NodeProperties}
     */
    public static Map<String,Object> component(Component component, Map<String,Object> properties) {
        Component canonical = component.getCanonicalComponent();
        // every entry the document has for this id, the duplicates included -- a duplicate is a further
        // entry for the same component, and the entries are exactly what tells the occurrences apart
        return node(canonical.getId(), TYPE_COMPONENT, canonical.getEntryLocations(), properties);
    }

    /** The representation of a vulnerability, see {@link #component(Component, Map)}. */
    public static Map<String,Object> vulnerability(Vulnerability vulnerability,
                                                   Map<String,Object> properties) {
        return node(vulnerability.getId(), TYPE_VULNERABILITY, vulnerability.getLocations(), properties);
    }

    /** The representation of a license, see {@link #component(Component, Map)}. */
    public static Map<String,Object> license(License license, Map<String,Object> properties) {
        return node(license.getId(), TYPE_LICENSE, license.getLocations(), properties);
    }

    private static Map<String,Object> node(String id, String type, List<Location> locations,
                                           Map<String,Object> properties) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", id);
        result.put("type", type);
        if (locations != null && !locations.isEmpty()) {
            result.put("location", location(locations.get(0)));
            if (locations.size() > 1) {
                List<Map<String,Object>> all = new ArrayList<>();
                for (Location location : locations) {
                    all.add(location(location));
                }
                result.put("locations", all);
            }
        }
        result.put("properties", properties);
        return result;
    }

    /** A range of lines of the SBOM source document, as it is served. */
    public static Map<String,Object> location(Location location) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("firstLine", Integer.valueOf(location.getFirstLine()));
        result.put("lastLine", Integer.valueOf(location.getLastLine()));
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

    /**
     * A short reference to a license. The name is only there if the document named the license: the id
     * it is known by is not a name the document gave it.
     */
    public static Map<String,Object> licenseReference(License license) {
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("id", license.getId());
        String name = license.getStringProperty(Component.NAME);
        if (name != null) {
            result.put("name", name);
        }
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
