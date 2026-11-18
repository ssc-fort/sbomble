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
import io.sbomble.model.License;
import io.sbomble.model.Metadata;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Imports SPDX documents in the JSON serialisation (SPDX 2.2 and 2.3) into the domain model.
 *
 * <p>SPDX packages become components, SPDX relationships become dependency relationships, and the
 * license expressions of a package (<code>licenseConcluded</code> / <code>licenseDeclared</code>) become
 * license relationships. SPDX 2.x has no vulnerability model, vulnerabilities are recovered from external
 * references in the <code>SECURITY</code> category if those references contain a CVE or advisory id.</p>
 *
 * <p>Fields a package is imported from are not also kept as properties of the component: what the
 * document says about a license or a vulnerability belongs to the license or vulnerability node.</p>
 *
 * <p>Every node is also given the lines of the document the entry it was imported from was written on,
 * taken from the {@link Locations} index that was filled in while the document was read: the entry of a
 * package, the <code>licenseDeclared</code> or <code>licenseConcluded</code> field a license was named
 * in, and the external reference a vulnerability was recovered from. A license or a vulnerability that
 * several packages name collects one location per package that names it.</p>
 *
 * @author jens dietrich
 */
public class SpdxParser {

    private static final Logger LOGGER = SBOMParser.LOGGER;

    private static final Pattern CVE_IN_TEXT = Pattern.compile("CVE-\\d{4}-\\d{4,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern ADVISORY_IN_TEXT = Pattern.compile("(GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|RUSTSEC-\\d{4}-\\d{4}|PYSEC-\\d{4}-\\d+|GO-\\d{4}-\\d+|OSV-\\d{4}-\\d+)", Pattern.CASE_INSENSITIVE);

    /** document fields that are represented in the domain model and therefore not part of the metadata */
    private static final Set<String> DOCUMENT_FIELDS_IN_THE_MODEL = new LinkedHashSet<>(Arrays.asList(
            "packages", "relationships", "files", "snippets", "hasExtractedLicensingInfos",
            "documentDescribes"));

    /** package fields that are represented as license relationships in the domain model */
    private static final String[] PACKAGE_RELATIONSHIP_FIELDS = {"licenseConcluded", "licenseDeclared"};

    /** relationship types where the source depends on the target, and the kind of each */
    private static final Map<String,String> FORWARD_RELATIONSHIPS = new LinkedHashMap<>();
    /** relationship types where the target depends on the source, and the forward kind of each */
    private static final Map<String,String> INVERSE_RELATIONSHIPS = new LinkedHashMap<>();
    /** relationship types that make the source of the relationship a test dependency */
    private static final List<String> TEST_RELATIONSHIPS = new ArrayList<>();

    static {
        FORWARD_RELATIONSHIPS.put("DEPENDS_ON", Dependency.DEPENDS_ON);
        FORWARD_RELATIONSHIPS.put("CONTAINS", Dependency.CONTAINS);
        FORWARD_RELATIONSHIPS.put("HAS_PREREQUISITE", Dependency.PREREQUISITE);
        FORWARD_RELATIONSHIPS.put("STATIC_LINK", Dependency.STATIC_LINK);
        FORWARD_RELATIONSHIPS.put("DYNAMIC_LINK", Dependency.DYNAMIC_LINK);
        // the kind is the forward name, the edge is recorded the other way round
        INVERSE_RELATIONSHIPS.put("DEPENDENCY_OF", Dependency.DEPENDS_ON);
        INVERSE_RELATIONSHIPS.put("CONTAINED_BY", Dependency.CONTAINS);
        INVERSE_RELATIONSHIPS.put("PREREQUISITE_FOR", Dependency.PREREQUISITE);
        INVERSE_RELATIONSHIPS.put("BUILD_DEPENDENCY_OF", Dependency.BUILD);
        INVERSE_RELATIONSHIPS.put("DEV_DEPENDENCY_OF", Dependency.DEV);
        INVERSE_RELATIONSHIPS.put("TEST_DEPENDENCY_OF", Dependency.TEST);
        INVERSE_RELATIONSHIPS.put("RUNTIME_DEPENDENCY_OF", Dependency.RUNTIME);
        INVERSE_RELATIONSHIPS.put("OPTIONAL_DEPENDENCY_OF", Dependency.OPTIONAL);
        INVERSE_RELATIONSHIPS.put("PROVIDED_DEPENDENCY_OF", Dependency.PROVIDED);
        INVERSE_RELATIONSHIPS.put("OPTIONAL_COMPONENT_OF", Dependency.OPTIONAL_CONTAINS);
        // the source of one of these is used to test the target, not to run it
        TEST_RELATIONSHIPS.add("TEST_DEPENDENCY_OF");
        TEST_RELATIONSHIPS.add("TEST_OF");
        TEST_RELATIONSHIPS.add("TEST_CASE_OF");
        TEST_RELATIONSHIPS.add("TEST_TOOL_OF");
    }

    /**
     * Imports an SPDX document into the domain model.
     *
     * @param document the root of the parsed document
     * @param source where the document came from, typically a file name
     * @param model the domain model the document is imported into
     * @return the imported SBOM
     * @throws SBOMParseException if the document is not a supported SPDX document
     */
    public Sbom parse(JsonNode document, String source, DomainModel model) throws SBOMParseException {
        return parse(document, source, model, Locations.NONE);
    }

    /**
     * Imports an SPDX document into the domain model, recording for every node the lines of the document
     * the entry it was imported from was written on.
     *
     * @param document the root of the parsed document
     * @param source where the document came from, typically a file name
     * @param model the domain model the document is imported into
     * @param locations where the parts of the parsed document were written, see {@link Locations}
     * @return the imported SBOM
     * @throws SBOMParseException if the document is not a supported SPDX document
     */
    public Sbom parse(JsonNode document, String source, DomainModel model, Locations locations)
            throws SBOMParseException {
        if (document == null || !document.isObject()) {
            throw new SBOMParseException("not an SPDX document: " + source);
        }
        String specVersion = Json.text(document, "spdxVersion");
        if (specVersion != null && specVersion.startsWith("SPDX-3")) {
            throw new SBOMParseException("SPDX 3.x is not supported yet, document: " + source);
        }
        String namespace = Json.text(document, "documentNamespace");
        String id = namespace != null ? namespace : Ids.pseudoId("sbom", source);
        Sbom sbom = new Sbom(id, "SPDX", specVersion, source);
        importMetadata(document, sbom.getMetadata());

        Map<String,String> extractedLicenseNames = extractedLicenseNames(document);
        Map<String,Component> componentsBySpdxId = new LinkedHashMap<>();

        for (JsonNode packageNode : Json.array(document, "packages")) {
            importPackage(packageNode, model, sbom, componentsBySpdxId, extractedLicenseNames, locations);
        }

        Component root = findRoot(document, source, model, sbom, componentsBySpdxId);
        sbom.setRoot(root);

        int edges = importRelationships(document, model, componentsBySpdxId, root);
        CycloneDXParser.attachOrphans(sbom, root);

        LOGGER.info("imported SPDX {} document {} : {} components, {} dependency relationships",
                specVersion, source, Integer.valueOf(sbom.getImportedComponents().size()), Integer.valueOf(edges));
        return sbom;
    }

    /**
     * Imports what the document says about itself: every field of the document except the parts that are
     * represented in the domain model, in the order of the document. The <code>creationInfo</code> object
     * is kept nested, so that its values are addressed as <code>creationInfo.created</code> and
     * <code>creationInfo.creators.1</code>.
     */
    private void importMetadata(JsonNode document, Metadata metadata) {
        java.util.Iterator<Map.Entry<String,JsonNode>> fields = document.fields();
        while (fields.hasNext()) {
            Map.Entry<String,JsonNode> field = fields.next();
            if (DOCUMENT_FIELDS_IN_THE_MODEL.contains(field.getKey())) {
                continue;
            }
            metadata.set(field.getKey(), Json.toPlain(field.getValue()));
        }
    }

    private Map<String,String> extractedLicenseNames(JsonNode document) {
        Map<String,String> names = new HashMap<>();
        for (JsonNode info : Json.array(document, "hasExtractedLicensingInfos")) {
            String licenseId = Json.text(info, "licenseId");
            String name = Json.text(info, "name");
            if (licenseId != null && name != null) {
                names.put(licenseId, name);
            }
        }
        return names;
    }

    private Component importPackage(JsonNode node, DomainModel model, Sbom sbom,
                                    Map<String,Component> componentsBySpdxId,
                                    Map<String,String> extractedLicenseNames, Locations locations) {
        String name = Json.text(node, "name");
        String version = Json.text(node, "versionInfo");
        String purl = null;
        String cpe = null;
        List<JsonNode> externalRefs = Json.array(node, "externalRefs");
        for (JsonNode reference : externalRefs) {
            String type = lower(Json.text(reference, "referenceType"));
            String locator = Json.text(reference, "referenceLocator");
            if (locator == null || type == null) {
                continue;
            }
            if (purl == null && ("purl".equals(type) || "package-url".equals(type))) {
                purl = locator;
            } else if (cpe == null && ("cpe23type".equals(type) || "cpe22type".equals(type))) {
                cpe = locator;
            }
        }
        String id = Ids.componentId(purl, cpe, name, version);
        Component component = model.importComponent(id);
        // where this package is: a second package for an id the document already used becomes a
        // duplicate, and records the lines of its own entry rather than those of the first one
        locations.addTo(component, node);
        Json.copyProperties(node, component, PACKAGE_RELATIONSHIP_FIELDS);
        component.setPropertyIfAbsent(Component.NAME, name);
        component.setPropertyIfAbsent(Component.VERSION, version);
        component.setPropertyIfAbsent("purl", purl);
        component.setPropertyIfAbsent("cpe", cpe);
        sbom.addImportedComponent(component);

        String spdxId = Json.text(node, "SPDXID");
        if (spdxId != null) {
            componentsBySpdxId.put(spdxId, component);
        }
        importLicenses(node, model, component, extractedLicenseNames, locations);
        List<JsonNode> vulnerabilityRefs = importVulnerabilities(externalRefs, model, component, locations);
        keepExternalRefs(component, externalRefs, vulnerabilityRefs);
        return component;
    }

    private void importLicenses(JsonNode node, DomainModel model, Component component,
                                Map<String,String> extractedLicenseNames, Locations locations) {
        // the license is declared by a field of this package, so that field is where it is declared -- and
        // the package itself is the fallback for a serialisation that does not locate a plain value
        addLicenses(Json.text(node, "licenseDeclared"), model, component, extractedLicenseNames,
                Json.child(node, "licenseDeclared"), node, locations);
        addLicenses(Json.text(node, "licenseConcluded"), model, component, extractedLicenseNames,
                Json.child(node, "licenseConcluded"), node, locations);
    }

    private void addLicenses(String expression, DomainModel model, Component component,
                             Map<String,String> extractedLicenseNames, JsonNode field, JsonNode packageNode,
                             Locations locations) {
        for (String part : LicenseExpressions.split(expression)) {
            String name = extractedLicenseNames.get(part);
            if (!LicenseExpressions.namesALicense(name)) {
                // the document declares this license reference under something that is not a name, so the
                // reference itself is what the license is known by
                name = null;
            }
            String id = name != null ? Ids.licenseId(null, name, null) : Ids.licenseId(part, null, null);
            if (id == null) {
                continue;
            }
            License license = model.resolveLicense(id);
            locations.addTo(license, field, packageNode);
            // only what the document records: a license the document names keeps that name and the
            // reference it was declared under, one it does not name is known by its id alone
            license.setPropertyIfAbsent(Component.NAME, name);
            if (name != null) {
                license.setPropertyIfAbsent("licenseRef", part);
            }
            component.addLicense(license);
        }
    }

    /**
     * Recovers vulnerabilities from the external references of a package, and returns the references a
     * vulnerability was recovered from -- those are represented as a relationship and are therefore not
     * kept as a property of the component, see {@link #keepExternalRefs(Component, List, List)}. What the
     * reference says becomes a property of the vulnerability node.
     */
    private List<JsonNode> importVulnerabilities(List<JsonNode> externalRefs, DomainModel model,
                                                 Component component, Locations locations) {
        List<JsonNode> consumed = new ArrayList<>();
        for (JsonNode reference : externalRefs) {
            String category = lower(Json.text(reference, "referenceCategory"));
            if (category == null || !category.startsWith("security")) {
                continue;
            }
            String locator = Json.text(reference, "referenceLocator");
            String id = vulnerabilityIdIn(locator);
            if (id == null) {
                // a security reference that names no vulnerability -- a CPE, for instance. It stays with
                // the component, the model has nothing that represents it.
                continue;
            }
            consumed.add(reference);
            Vulnerability vulnerability = model.resolveVulnerability(id);
            // SPDX has no vulnerability model: the external reference of this package is the only place
            // the document mentions it, so a vulnerability collects one location per package it affects
            locations.addTo(vulnerability, reference);
            vulnerability.setPropertyIfAbsent("id", id);
            vulnerability.setPropertyIfAbsent("source", locator);
            vulnerability.setPropertyIfAbsent("referenceType", Json.text(reference, "referenceType"));
            vulnerability.setPropertyIfAbsent("comment", Json.text(reference, "comment"));
            vulnerability.setPropertyIfAbsent("sbomble:recoveredFrom", "SPDX external reference");
            component.addVulnerability(vulnerability);
        }
        return consumed;
    }

    /**
     * Keeps the external references of a package that the model does not represent as a relationship.
     * The property is overwritten in place, so it stays where the document had it; if every reference of
     * the package became a vulnerability, the property is removed.
     */
    private void keepExternalRefs(Component component, List<JsonNode> externalRefs,
                                  List<JsonNode> vulnerabilityRefs) {
        if (vulnerabilityRefs.isEmpty()) {
            return;
        }
        List<Object> kept = new ArrayList<>();
        for (JsonNode reference : externalRefs) {
            if (!containsIdentical(vulnerabilityRefs, reference)) {
                Object value = Json.toPlain(reference);
                if (value != null) {
                    kept.add(value);
                }
            }
        }
        if (kept.isEmpty()) {
            component.removeProperty("externalRefs");
        } else {
            component.setProperty("externalRefs", kept);
        }
    }

    private boolean containsIdentical(List<JsonNode> nodes, JsonNode node) {
        for (JsonNode candidate : nodes) {
            if (candidate == node) {
                return true;
            }
        }
        return false;
    }

    private String vulnerabilityIdIn(String text) {
        if (text == null) {
            return null;
        }
        Matcher cve = CVE_IN_TEXT.matcher(text);
        if (cve.find()) {
            return cve.group().toUpperCase(Locale.ROOT);
        }
        Matcher advisory = ADVISORY_IN_TEXT.matcher(text);
        if (advisory.find()) {
            return advisory.group();
        }
        return null;
    }

    private Component findRoot(JsonNode document, String source, DomainModel model, Sbom sbom,
                               Map<String,Component> componentsBySpdxId) {
        String documentId = Json.text(document, "SPDXID");
        List<String> describes = new ArrayList<>(Json.strings(document, "documentDescribes"));
        for (JsonNode relationship : Json.array(document, "relationships")) {
            String type = Json.text(relationship, "relationshipType");
            if (type == null) {
                continue;
            }
            String from = Json.text(relationship, "spdxElementId");
            String to = Json.text(relationship, "relatedSpdxElement");
            if ("DESCRIBES".equalsIgnoreCase(type) && from != null && from.equals(documentId) && to != null) {
                describes.add(to);
            } else if ("DESCRIBED_BY".equalsIgnoreCase(type) && to != null && to.equals(documentId) && from != null) {
                describes.add(from);
            }
        }
        for (String describedId : describes) {
            Component component = componentsBySpdxId.get(describedId);
            if (component != null) {
                return component;
            }
        }
        LOGGER.info("SPDX document {} does not describe a package, a root component is generated", source);
        String name = Json.text(document, "name");
        Component root = model.importComponent(Ids.pseudoId("component", "root:" + sbom.getId()));
        root.setProperty(Component.NAME, name != null ? name : source);
        root.setProperty("sbomble:generated", Boolean.TRUE);
        sbom.addImportedComponent(root);
        return root;
    }

    private int importRelationships(JsonNode document, DomainModel model,
                                    Map<String,Component> componentsBySpdxId, Component root) {
        int edges = 0;
        int skipped = 0;
        for (JsonNode relationship : Json.array(document, "relationships")) {
            String type = Json.text(relationship, "relationshipType");
            String from = Json.text(relationship, "spdxElementId");
            String to = Json.text(relationship, "relatedSpdxElement");
            if (type == null || from == null || to == null) {
                continue;
            }
            String normalisedType = type.toUpperCase(Locale.ROOT).replace('-', '_');
            String forwardKind = FORWARD_RELATIONSHIPS.get(normalisedType);
            String inverseKind = INVERSE_RELATIONSHIPS.get(normalisedType);
            boolean forward = forwardKind != null;
            boolean inverse = inverseKind != null;
            boolean test = TEST_RELATIONSHIPS.contains(normalisedType);
            if (!forward && !inverse && !test) {
                continue;
            }
            Component source = componentsBySpdxId.get(from);
            Component target = componentsBySpdxId.get(to);
            if (source == null || target == null) {
                // relationships can also refer to files and snippets, those are not part of the model
                skipped++;
                continue;
            }
            if (test) {
                // rule 1: the document says this package is used to test another one, see Scopes
                source.setTest(true);
            }
            if (!forward && !inverse) {
                continue;
            }
            if (forward) {
                source.addDependency(target, forwardKind);
            } else {
                target.addDependency(source, inverseKind);
            }
            edges++;
        }
        if (skipped > 0) {
            LOGGER.info("{} SPDX relationships were skipped, they do not connect two packages",
                    Integer.valueOf(skipped));
        }
        return edges;
    }

    private String lower(String value) {
        return value == null ? null : value.trim().toLowerCase(Locale.ROOT);
    }
}
