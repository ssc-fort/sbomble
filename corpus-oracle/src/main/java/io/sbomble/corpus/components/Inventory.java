package io.sbomble.corpus.components;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.SBOMParser;
import io.sbomble.corpus.Document;
import io.sbomble.corpus.Spdx;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Component;
import io.sbomble.model.Ids;
import io.sbomble.model.Sbom;
import io.sbomble.sbom.Json;
import org.cyclonedx.model.Bom;
import org.cyclonedx.parsers.JsonParser;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.model.v2.ExternalRef;
import org.spdx.library.model.v2.SpdxPackage;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Locale;
import java.util.List;
import java.util.Set;

/**
 * The components a document inventories, by the ids sbomble gives a component.
 *
 * <p>sbomble's model is keyed by {@link Ids#componentId} -- a purl, else a cpe, else an id it
 * generates from the name -- so its side is a set of ids. The reference implementation keeps one
 * object per entry, so its side is one entry per listing, translated into the ids that rule would
 * give it.</p>
 */
public final class Inventory {

    /** What the SPDX store calls a package. */
    private static final String PACKAGE = "Package";

    private static final ObjectMapper MAPPER = new ObjectMapper();


    private Inventory() {
    }

    /**
     * What the reference implementation reads from a CycloneDX document. The subject of the document is
     * left out: {@code metadata.component} is what the document is about rather than something it
     * inventories, and the implementation keeps it apart from the components for that reason.
     */
    public static List<Set<String>> cycloneDx(Document document) {
        List<Set<String>> inventory = new ArrayList<>();
        try {
            Bom bom = new JsonParser().parse(document.path().toFile());
            add(bom == null ? null : bom.getComponents(), inventory);
        } catch (Throwable unreadable) {
            // a document the reference implementation cannot read has an empty inventory
            return List.of();
        }
        return components(inventory);
    }

    /**
     * What the reference implementation reads from an SPDX document.
     */
    public static List<Set<String>> spdx(Document document) {
        List<Set<String>> inventory = new ArrayList<>();
        try {
            for (SpdxPackage spdxPackage : Spdx.of(document).elements(PACKAGE, SpdxPackage.class)) {
                inventory.add(ids(spdxPackage));
            }
        } catch (Throwable unreadable) {
            return List.of();
        }
        return components(inventory);
    }

    /**
     * These listings as components, by the rule {@code DomainModel.importComponent} applies: a purl or
     * a cpe identifies one component however often it is listed, a generated id one per listing,
     * numbered -- the second {@code lib.rs} becomes {@code ...lib.rs:2} -- because a name is not an
     * identity.
     */
    private static List<Set<String>> components(List<Set<String>> inventory) {
        List<Set<String>> components = new ArrayList<>();
        Set<Set<String>> identified = new LinkedHashSet<>();
        Map<String, Integer> listings = new LinkedHashMap<>();
        for (Set<String> ids : inventory) {
            String generated = generatedId(ids);
            if (generated == null) {
                if (identified.add(ids)) {
                    components.add(ids);
                }
            } else {
                int listing = listings.merge(generated, 1, Integer::sum);
                components.add(Set.of(listing == 1 ? generated : generated + ":" + listing));
            }
        }
        return components;
    }

    /** The generated id of a component, or null where a purl or a cpe identifies it. */
    private static String generatedId(Set<String> ids) {
        // FIXME decides for the whole set from its first id
        for (String id : ids) {
            return Ids.isPseudoId(id) ? id : null;
        }
        return null;
    }

    /** The ids a package of an SPDX document could be identified by, one per locator it carries. */
    public static Set<String> ids(SpdxPackage spdxPackage) throws InvalidSPDXAnalysisException {
        Set<String> purls = new LinkedHashSet<>();
        Set<String> cpes = new LinkedHashSet<>();
        for (ExternalRef reference : spdxPackage.getExternalRefs()) {
            String type = type(reference);
            String locator = reference.getReferenceLocator();
            if (type == null || locator == null) {
                continue;
            }
            if (type.endsWith("purl") || type.endsWith("package-url")) {
                purls.add(locator);
            } else if (type.endsWith("cpe23type") || type.endsWith("cpe22type")) {
                cpes.add(locator);
            }
        }
        return ids(purls, cpes, spdxPackage.getName().orElse(null),
                spdxPackage.getVersionInfo().orElse(null));
    }

    /**
     * The ids {@link Ids#componentId} gives a component that carries these locators: one per purl, or
     * one per cpe where it carries no purl, or the one the name and version give where it carries
     * neither.
     */
    private static Set<String> ids(Set<String> purls, Set<String> cpes, String name, String version) {
        Set<String> ids = new LinkedHashSet<>();
        for (String purl : purls) {
            ids.add(Ids.componentId(purl, null, name, version));
        }
        if (ids.isEmpty()) {
            for (String cpe : cpes) {
                ids.add(Ids.componentId(null, cpe, name, version));
            }
        }
        if (ids.isEmpty()) {
            ids.add(Ids.componentId(null, null, name, version));
        }
        return ids;
    }

    /** What a reference says it is, as the store writes it: a uri ending in the type's own name. */
    private static String type(ExternalRef reference) throws InvalidSPDXAnalysisException {
        // FIXME a null reference type empties the whole inventory, as the caller catches it
        String uri = reference.getReferenceType().getIndividualURI();
        return uri == null ? null : uri.toLowerCase(Locale.ROOT);
    }

    /**
     * What sbomble reads from a document.
     *
     * <p>The root is left out where it is only the subject of the document, as {@link #subject} decides.
     * The components it reads are otherwise every component of the model, nested ones included.</p>
     */
    public static Set<String> sbomble(Document document) {
        try {
            Sbom sbom = new SBOMParser().parse(document.path(), new DomainModel());
            if (sbom == null) {
                return Set.of();
            }
            Set<String> components = new LinkedHashSet<>();
            for (Component component : sbom.getImportedComponents()) {
                components.add(component.getId());
            }
            Component root = sbom.getRoot();
            if (root != null && subject(document, root)) {
                components.remove(root.getId());
            }
            return components;
        } catch (LinkageError broken) {
            // the parser is not on the classpath: the run is broken, not the document
            throw broken;
        } catch (Throwable unreadable) {
            return Set.of();
        }
    }

    /**
     * Whether the root is the subject of the document and nothing the document inventories, which is
     * what the reference implementation does not offer.
     *
     * <p>In CycloneDX the subject is the {@code metadata.component}, which the implementation keeps
     * apart from the components -- unless the document lists it among them as well, as cdxgen does,
     * where it is a component like any other. The two are one node of the model, identified once, so
     * what decides it is whether the document lists the id.</p>
     *
     * <p>In SPDX the subject is the package the document describes, which is a package like any other,
     * so it is the subject only where sbomble generated it, which it does where a document describes
     * nothing and no reader but sbomble has it.</p>
     */
    private static boolean subject(Document document, Component root) {
        return switch (document.standard()) {
            case CYCLONE_DX -> !listed(document).contains(root.getId());
            case SPDX -> generated(root);
        };
    }

    /**
     * The ids the {@code components} of a CycloneDX document carry, by the rule
     * {@code CycloneDXParser.importComponent} identifies a component by. Read from the document rather
     * than from the model, which holds the subject and the components as one set, and rather than from
     * the reference implementation, which would make what sbomble read depend on what it read.
     */
    private static Set<String> listed(Document document) {
        Set<String> ids = new LinkedHashSet<>();
        try {
            listed(Json.array(MAPPER.readTree(document.path().toFile()), "components"), ids);
        } catch (Throwable unreadable) {
        }
        return ids;
    }

    /** The ids of these component nodes, and of the components nested in them. */
    private static void listed(List<JsonNode> nodes, Set<String> ids) {
        for (JsonNode node : nodes) {
            String name = Json.text(node, "name");
            String group = Json.text(node, "group");
            ids.add(Ids.componentId(Json.text(node, "purl"), Json.text(node, "cpe"),
                    group == null ? name : group + ":" + name, Json.text(node, "version")));
            listed(Json.array(node, "components"), ids);
        }
    }

    /** Whether sbomble made this component up because the document named no subject. */
    private static boolean generated(Component component) {
        return component.getProperty("sbomble:generated") != null;
    }

    /** The ids of every component, and of the components nested in it. */
    private static void add(List<org.cyclonedx.model.Component> listed, List<Set<String>> inventory) {
        if (listed == null) {
            return;
        }
        for (org.cyclonedx.model.Component component : listed) {
            inventory.add(ids(component));
            add(component.getComponents(), inventory);
        }
    }

    /**
     * The ids a component of a CycloneDX document could be identified by. A component carries one purl
     * and one cpe, so the choice the SPDX packages leave open does not arise here.
     */
    public static Set<String> ids(org.cyclonedx.model.Component component) {
        String name = component.getName();
        String group = component.getGroup();
        return ids(locators(component.getPurl()), locators(component.getCpe()),
                group == null ? name : group + ":" + name, component.getVersion());
    }

    /** The locators a field holds: the one it names, or none. */
    private static Set<String> locators(String locator) {
        return locator == null ? Set.of() : Set.of(locator);
    }
}
