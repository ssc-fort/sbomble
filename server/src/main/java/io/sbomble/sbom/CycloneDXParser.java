/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import io.sbomble.SBOMParser;
import io.sbomble.model.Component;
import io.sbomble.model.Dependency;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Ids;
import io.sbomble.model.Scopes;
import io.sbomble.model.License;
import io.sbomble.model.Metadata;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Imports CycloneDX documents (JSON, and XML via {@link CycloneDXXmlConverter}) into the domain model.
 *
 * <p>Supports CycloneDX 1.2 - 1.6: the parser reads the parts of the schema the domain model represents
 * (components, the dependency graph, vulnerabilities and licenses), everything else that is attached to a
 * component, a vulnerability or a license is retained as a property, in document order.</p>
 *
 * <p>Every node is also given the lines of the entry it was imported from, taken from the
 * {@link Locations} index that was filled in while the document was read: the entry of a component, the
 * entry of a vulnerability, and the entry of the licenses array a license was declared in -- which is
 * inside the component that declared it, so a license declared by several components has one location per
 * declaration.</p>
 *
 * @author jens dietrich
 */
public class CycloneDXParser {

    private static final Logger LOGGER = SBOMParser.LOGGER;

    /** component fields that are represented as relationships in the domain model */
    private static final String[] COMPONENT_RELATIONSHIP_FIELDS = {"licenses", "components", "vulnerabilities"};

    /** document fields that are represented in the domain model and therefore not part of the metadata */
    private static final Set<String> DOCUMENT_FIELDS_IN_THE_MODEL = new LinkedHashSet<>(Arrays.asList(
            "components", "dependencies", "vulnerabilities", "services", "compositions", "annotations",
            "formulation", "declarations", "definitions"));

    /**
     * The references a document uses to point at its components: bom-refs and purls.
     *
     * <p>A reference that does not match a component exactly is looked up by its purl coordinates
     * (type, namespace, name and version) as long as that is unambiguous. Tools that enrich an SBOM
     * rewrite the references they emit: a vulnerability scanner may report that it affects
     * <code>pkg:maven/g/a@1.0?package-id=...&amp;type=jar</code> while the component the document
     * declares has the purl <code>pkg:maven/g/a@1.0?type=jar</code>. Without this fallback the finding
     * would be dropped.</p>
     */
    private static final class References {

        private final Map<String,Component> byReference = new LinkedHashMap<>();
        private final Map<String,Component> byCoordinates = new LinkedHashMap<>();
        private final Set<String> ambiguousCoordinates = new LinkedHashSet<>();

        void register(String reference, Component component) {
            if (reference == null || reference.trim().isEmpty() || component == null) {
                return;
            }
            byReference.putIfAbsent(reference, component);
            String coordinates = Ids.purlCoordinates(reference);
            if (coordinates == null) {
                return;
            }
            Component known = byCoordinates.get(coordinates);
            if (known == null) {
                byCoordinates.put(coordinates, component);
            } else if (known.getCanonicalComponent() != component.getCanonicalComponent()) {
                // several components share these coordinates and differ only in their qualifiers,
                // so a reference by coordinates alone cannot be resolved
                ambiguousCoordinates.add(coordinates);
            }
        }

        /** The component a reference points at, null if it cannot be resolved. */
        Component resolve(String reference) {
            if (reference == null || reference.trim().isEmpty()) {
                return null;
            }
            Component component = byReference.get(reference);
            if (component != null) {
                return component;
            }
            String coordinates = Ids.purlCoordinates(reference);
            if (coordinates == null || ambiguousCoordinates.contains(coordinates)) {
                return null;
            }
            return byCoordinates.get(coordinates);
        }

        boolean isAmbiguous(String reference) {
            String coordinates = Ids.purlCoordinates(reference);
            return coordinates != null && ambiguousCoordinates.contains(coordinates);
        }
    }

    /**
     * Imports a CycloneDX document into the domain model.
     *
     * @param bom the root of the parsed document
     * @param source where the document came from, typically a file name
     * @param model the domain model the document is imported into
     * @return the imported SBOM
     * @throws SBOMParseException if the document is not a CycloneDX document
     */
    public Sbom parse(JsonNode bom, String source, DomainModel model) throws SBOMParseException {
        return parse(bom, source, model, Locations.NONE);
    }

    /**
     * Imports a CycloneDX document into the domain model, recording for every node the lines of the
     * document the entry it was imported from was written on.
     *
     * @param bom the root of the parsed document
     * @param source where the document came from, typically a file name
     * @param model the domain model the document is imported into
     * @param locations where the parts of the parsed document were written, see {@link Locations}
     * @return the imported SBOM
     * @throws SBOMParseException if the document is not a CycloneDX document
     */
    public Sbom parse(JsonNode bom, String source, DomainModel model, Locations locations)
            throws SBOMParseException {
        if (bom == null || !bom.isObject()) {
            throw new SBOMParseException("not a CycloneDX document: " + source);
        }
        String specVersion = Json.text(bom, "specVersion");
        String serialNumber = Json.text(bom, "serialNumber");
        String id = sbomId(serialNumber, source);
        Sbom sbom = new Sbom(id, "CycloneDX", specVersion, source);
        importMetadata(bom, sbom.getMetadata());

        References references = new References();
        List<Component[]> nestedEdges = new ArrayList<>();

        Component root = importRoot(bom, source, model, sbom, references, locations);
        sbom.setRoot(root);

        for (JsonNode componentNode : Json.array(bom, "components")) {
            importComponentTree(componentNode, model, sbom, references, null, nestedEdges, locations);
        }

        List<JsonNode> dependencies = Json.array(bom, "dependencies");
        int edges = 0;
        for (JsonNode dependency : dependencies) {
            Component from = resolveReference(Json.text(dependency, "ref"), references, model);
            if (from == null) {
                continue;
            }
            for (String dependsOn : Json.strings(dependency, "dependsOn")) {
                Component to = resolveReference(dependsOn, references, model);
                if (to != null) {
                    from.addDependency(to, Dependency.DEPENDS_ON);
                    edges++;
                }
            }
        }
        // nesting states containment whether or not the document also states a dependency graph
        for (Component[] edge : nestedEdges) {
            edge[0].addDependency(edge[1], Dependency.CONTAINS);
            edges++;
        }

        importVulnerabilities(bom, model, references, locations);
        attachOrphans(sbom, root);

        LOGGER.info("imported CycloneDX {} document {} : {} components, {} dependency relationships",
                specVersion, source, sbom.getImportedComponents().size(), Integer.valueOf(edges));
        return sbom;
    }

    private String sbomId(String serialNumber, String source) {
        if (serialNumber != null && !serialNumber.trim().isEmpty()) {
            return serialNumber.trim();
        }
        return Ids.pseudoId("sbom", source);
    }

    /**
     * Imports what the document says about itself: every field of the document except the parts that are
     * represented in the domain model, in the order of the document. The <code>metadata</code> object is
     * kept nested, so that its values are addressed as <code>metadata.timestamp</code>,
     * <code>metadata.tools.components.1.name</code> and so on; its <code>component</code> is left out, it
     * is the root of the SBOM and is imported as a component.
     */
    private void importMetadata(JsonNode bom, Metadata metadata) {
        Iterator<Map.Entry<String,JsonNode>> fields = bom.fields();
        while (fields.hasNext()) {
            Map.Entry<String,JsonNode> field = fields.next();
            String name = field.getKey();
            if (DOCUMENT_FIELDS_IN_THE_MODEL.contains(name)) {
                continue;
            }
            Object value = Json.toPlain(field.getValue());
            if ("metadata".equals(name) && value instanceof Map) {
                ((Map<?,?>) value).remove("component");
            }
            metadata.set(name, value);
        }
    }

    private Component importRoot(JsonNode bom, String source, DomainModel model, Sbom sbom,
                                 References references, Locations locations) {
        JsonNode metadata = Json.child(bom, "metadata");
        JsonNode rootNode = Json.child(metadata, "component");
        if (rootNode != null && rootNode.isObject()) {
            return importComponent(rootNode, model, sbom, references, locations);
        }
        LOGGER.info("CycloneDX document {} has no metadata component, a root component is generated", source);
        Component root = model.importComponent(Ids.pseudoId("component", "root:" + sbom.getId()));
        root.setProperty(Component.NAME, source);
        root.setProperty("type", "application");
        root.setProperty("sbomble:generated", Boolean.TRUE);
        sbom.addImportedComponent(root);
        return root;
    }

    private void importComponentTree(JsonNode node, DomainModel model, Sbom sbom,
                                     References references, Component parent,
                                     List<Component[]> nestedEdges, Locations locations) {
        if (node == null || !node.isObject()) {
            return;
        }
        Component component = importComponent(node, model, sbom, references, locations);
        if (parent != null) {
            nestedEdges.add(new Component[] {parent, component});
        }
        for (JsonNode nested : Json.array(node, "components")) {
            importComponentTree(nested, model, sbom, references, component, nestedEdges, locations);
        }
    }

    private Component importComponent(JsonNode node, DomainModel model, Sbom sbom,
                                      References references, Locations locations) {
        String purl = Json.text(node, "purl");
        String cpe = Json.text(node, "cpe");
        String name = Json.text(node, "name");
        String group = Json.text(node, "group");
        String version = Json.text(node, "version");
        String qualifiedName = group == null ? name : group + ":" + name;
        String id = Ids.componentId(purl, cpe, qualifiedName, version);

        Component component = model.importComponent(id);
        // where this entry is: a second entry for an id the document already used becomes a duplicate,
        // and the duplicate records the lines of its own entry rather than those of the first one
        locations.addTo(component, node);
        Json.copyProperties(node, component, COMPONENT_RELATIONSHIP_FIELDS);
        component.setPropertyIfAbsent(Component.NAME, name);
        component.setPropertyIfAbsent(Component.VERSION, version);
        if (Scopes.hasDeclaredTestScope(component)) {
            // rule 1: the document records this component as a test dependency
            component.setTest(true);
        }
        sbom.addImportedComponent(component);

        // components are referenced by their bom-ref, and by their purl
        references.register(Json.text(node, "bom-ref"), component);
        references.register(purl, component);
        importLicenses(node, model, component, locations);
        return component;
    }

    private void importLicenses(JsonNode node, DomainModel model, Component component,
                                Locations locations) {
        for (JsonNode entry : Json.array(node, "licenses")) {
            JsonNode license = Json.child(entry, "license");
            if (license != null && license.isObject()) {
                addLicense(model, component, Json.text(license, "id"), Json.text(license, "name"),
                        Json.text(license, "url"), license, entry, locations);
            } else {
                String expression = Json.text(entry, "expression");
                if (expression != null) {
                    // the expression itself does not become a property of the component: what it names
                    // is the licenses relationship, and what is known about a license belongs to the
                    // license node
                    List<String> parts = LicenseExpressions.split(expression);
                    if (parts.isEmpty()) {
                        LOGGER.info("the licenses field of component {} does not name a license: {}",
                                component.getId(), expression);
                    }
                    for (String part : parts) {
                        addLicense(model, component, part, null, null, null, entry, locations);
                    }
                }
            }
        }
    }

    private void addLicense(DomainModel model, Component component, String spdxId, String name, String url,
                            JsonNode details, JsonNode entry, Locations locations) {
        if (!LicenseExpressions.namesALicense(spdxId) && !LicenseExpressions.namesALicense(name)) {
            // neither the id nor the name of this entry names a license -- NOASSERTION, or something a
            // tool left in the field. A url still identifies one, and the license is kept under it.
            if (url == null) {
                return;
            }
            spdxId = null;
            name = null;
        }
        String id = Ids.licenseId(spdxId, name, url);
        if (id == null) {
            return;
        }
        License license = model.resolveLicense(id);
        // a license is one node however many components declare it, so it collects one location per
        // declaration -- the entry of the licenses array, which lies inside the component that declared it
        locations.addTo(license, entry, details);
        if (details != null) {
            // the licence text can be very large, it is not retained
            Json.copyProperties(details, license, "text");
        }
        // only what the document records: the id of the entry is already the id of the license node, so
        // it is not repeated under a name of ours, and a license the document does not name has no name
        license.setPropertyIfAbsent(Component.NAME, name);
        license.setPropertyIfAbsent("url", url);
        component.addLicense(license);
    }

    private void importVulnerabilities(JsonNode bom, DomainModel model, References references,
                                       Locations locations) {
        for (JsonNode node : Json.array(bom, "vulnerabilities")) {
            List<String> aliases = new ArrayList<>();
            for (JsonNode reference : Json.array(node, "references")) {
                String referenceId = Json.text(reference, "id");
                if (referenceId != null) {
                    aliases.add(referenceId);
                }
            }
            String id = Ids.vulnerabilityId(Json.text(node, "id"), aliases);
            Vulnerability vulnerability = model.resolveVulnerability(id);
            locations.addTo(vulnerability, node);
            Json.copyProperties(node, vulnerability, "affects");

            Set<String> refs = new LinkedHashSet<>();
            for (JsonNode affects : Json.array(node, "affects")) {
                String ref = Json.text(affects, "ref");
                if (ref != null) {
                    refs.add(ref);
                }
            }
            for (String ref : refs) {
                Component component = references.resolve(ref);
                if (component == null) {
                    component = model.getComponent(ref);
                }
                if (component == null) {
                    LOGGER.error("vulnerability {} affects the component reference {}, which this document "
                            + "does not declare{}", new Object[] {id, ref,
                            references.isAmbiguous(ref) ? " unambiguously" : ""});
                } else {
                    component.addVulnerability(vulnerability);
                }
            }
        }
    }

    private Component resolveReference(String ref, References references, DomainModel model) {
        if (ref == null || ref.trim().isEmpty()) {
            return null;
        }
        Component component = references.resolve(ref);
        if (component != null) {
            return component;
        }
        LOGGER.info("resolving the component reference {}, which this document does not declare", ref);
        Component resolved = model.resolveComponent(ref);
        references.register(ref, resolved);
        return resolved;
    }

    /**
     * Attaches components that were imported from this document but are not reachable from its root to the
     * root, so that the tree exposes all components of the document.
     */
    static void attachOrphans(Sbom sbom, Component root) {
        Set<Component> reachable = new HashSet<>();
        collectReachable(root, reachable);
        int orphans = 0;
        for (Component component : sbom.getImportedComponents()) {
            if (!reachable.contains(component)) {
                root.addDependency(component);
                collectReachable(component, reachable);
                orphans++;
            }
        }
        if (orphans > 0) {
            LOGGER.info("{} components of {} are not reachable from its root and were attached to the root",
                    Integer.valueOf(orphans), sbom.getSource());
        }
    }

    private static void collectReachable(Component component, Set<Component> reachable) {
        if (component == null || !reachable.add(component)) {
            return;
        }
        for (Component dependency : component.getDependencies()) {
            collectReachable(dependency, reachable);
        }
    }
}
