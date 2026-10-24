package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Document;
import io.sbomble.corpus.Spdx;
import io.sbomble.corpus.components.Inventory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Service;
import org.cyclonedx.parsers.JsonParser;
import org.spdx.library.model.v2.SpdxDocument;
import org.spdx.library.model.v2.SpdxElement;
import org.spdx.library.model.v2.SpdxFile;
import org.spdx.library.model.v2.SpdxPackage;
import org.spdx.library.model.v2.SpdxSnippet;
import org.spdx.library.model.v2.Relationship;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The relationships a document states, read by the reference implementation of its standard.
 *
 * <p>A relationship is read as the document states it: its own type, its own direction, and both of its
 * ends whatever kind of thing they are. What sbomble does with it is not decided here, see
 * {@link Reading}.</p>
 *
 * <p>A component end carries the ids of {@code Ids.componentId}, as {@link Inventory} gives them, so
 * that identity is sbomble's own rule on both sides of the comparison.</p>
 */
public final class Statements {

    /** What the SPDX store calls the kinds of element that can carry a relationship. */
    private static final String[] ELEMENTS = {"Package", "File", "Snippet"};


    private Statements() {
    }

    /**
     * The relationships a CycloneDX document states: its dependency graph, its {@code provides}
     * entries, and the nesting of its components.
     */
    public static List<Stated> cycloneDx(Document document) {
        List<Stated> stated = new ArrayList<>();
        try {
            Bom bom = new JsonParser().parse(document.path().toFile());
            if (bom == null) {
                return List.of();
            }
            Map<String,Endpoint> ends = ends(bom);
            graph(bom, ends, stated);
            nesting(bom.getComponents(), null, ends, stated);
        } catch (Throwable unreadable) {
            // a document the reference implementation cannot read states nothing; which documents those
            // are is what the acceptance pass reports
            return List.of();
        }
        return stated;
    }

    /** The relationships an SPDX document states, as every element of it carries them. */
    public static List<Stated> spdx(Document document) {
        List<Stated> stated = new ArrayList<>();
        try {
            Spdx spdx = Spdx.of(document);
            relationships(spdx.document(), stated);
            for (String element : ELEMENTS) {
                for (SpdxElement source : spdx.elements(element, SpdxElement.class)) {
                    relationships(source, stated);
                }
            }
        } catch (Throwable unreadable) {
            return List.of();
        }
        return stated;
    }

    /** The relationships one SPDX element carries, as the relationships it is the source of. */
    private static void relationships(SpdxElement source, List<Stated> stated) {
        try {
            for (Relationship relationship : source.getRelationships()) {
                stated.add(new Stated(relationship.getRelationshipType().name(), endpoint(source),
                        endpoint(relationship.getRelatedSpdxElement().orElse(null))));
            }
        } catch (Throwable unreadable) {
            // an element whose relationships cannot be read states none of them
        }
    }

    /** The end an SPDX element is: a package has ids, every other kind of element has none. */
    private static Endpoint endpoint(SpdxElement element) {
        if (element == null) {
            return new Endpoint.Unresolved("");
        }
        String reference = element.getId();
        try {
            if (element instanceof SpdxPackage spdxPackage) {
                return new Endpoint.Component(reference, Inventory.ids(spdxPackage));
            }
        } catch (Throwable unreadable) {
            return new Endpoint.Unresolved(reference);
        }
        if (element instanceof SpdxFile) {
            return new Endpoint.File(reference);
        }
        if (element instanceof SpdxSnippet) {
            return new Endpoint.Snippet(reference);
        }
        if (element instanceof SpdxDocument) {
            return new Endpoint.Subject(reference);
        }
        return new Endpoint.Unresolved(reference);
    }

    /**
     * The ends a CycloneDX document declares, by the references it would be pointed at by: the bom-ref
     * of a component or a service, and the purl of a component.
     *
     * <p>The purl as well as the bom-ref because a reference that matches no bom-ref is resolved by
     * purl, which is what sbomble does too -- a reference resolved differently on the two sides is a
     * difference in reading the graph and not in the graph itself.</p>
     */
    private static Map<String,Endpoint> ends(Bom bom) {
        Map<String,Endpoint> ends = new LinkedHashMap<>();
        // singletonList rather than List.of: a document may carry metadata and no component of it
        components(bom.getMetadata() == null ? null
                : Collections.singletonList(bom.getMetadata().getComponent()), ends);
        components(bom.getComponents(), ends);
        for (Service service : bom.getServices() == null ? List.<Service>of() : bom.getServices()) {
            reference(ends, service.getBomRef(), new Endpoint.Service(service.getBomRef()));
        }
        return ends;
    }

    /** The ends these components and the components nested in them are. */
    private static void components(List<org.cyclonedx.model.Component> listed,
                                   Map<String,Endpoint> ends) {
        if (listed == null) {
            return;
        }
        for (org.cyclonedx.model.Component component : listed) {
            if (component == null) {
                continue;
            }
            Set<String> ids = Inventory.ids(component);
            Endpoint end = new Endpoint.Component(reference(component), ids);
            reference(ends, component.getBomRef(), end);
            reference(ends, component.getPurl(), end);
            components(component.getComponents(), ends);
        }
    }

    /**
     * How a CycloneDX document names a component: its bom-ref, or its purl where it carries no
     * bom-ref, or nothing, which is what a component nested in another may be given.
     */
    private static String reference(org.cyclonedx.model.Component component) {
        if (component.getBomRef() != null) {
            return component.getBomRef();
        }
        return component.getPurl() != null ? component.getPurl() : "";
    }

    /** Records that this reference points at this end, the first declaration of it winning. */
    private static void reference(Map<String,Endpoint> ends, String reference, Endpoint end) {
        if (reference != null && !reference.isBlank()) {
            ends.putIfAbsent(reference, end);
        }
    }

    /** The {@code dependsOn} and {@code provides} entries of a CycloneDX dependency graph. */
    private static void graph(Bom bom, Map<String,Endpoint> ends, List<Stated> stated) {
        if (bom.getDependencies() == null) {
            return;
        }
        for (Dependency dependency : bom.getDependencies()) {
            Endpoint from = end(ends, dependency.getRef());
            for (Dependency dependsOn : children(dependency.getDependencies())) {
                stated.add(new Stated(Types.DEPENDS_ON_FIELD, from, end(ends, dependsOn.getRef())));
            }
            for (BomReference provides : references(dependency.getProvides())) {
                stated.add(new Stated(Types.PROVIDES_FIELD, from, end(ends, provides.getRef())));
            }
        }
    }

    /** The nesting of these components, one relationship per component nested in another. */
    private static void nesting(List<org.cyclonedx.model.Component> listed, Endpoint parent,
                                Map<String,Endpoint> ends, List<Stated> stated) {
        if (listed == null) {
            return;
        }
        for (org.cyclonedx.model.Component component : listed) {
            if (component == null) {
                continue;
            }
            Endpoint end = new Endpoint.Component(reference(component), Inventory.ids(component));
            if (parent != null) {
                stated.add(new Stated(Types.NESTED_COMPONENT_FIELD, parent, end));
            }
            nesting(component.getComponents(), end, ends, stated);
        }
    }

    /** The end a CycloneDX reference points at, unresolved where the document declares no such end. */
    private static Endpoint end(Map<String,Endpoint> ends, String reference) {
        if (reference == null) {
            return new Endpoint.Unresolved("");
        }
        Endpoint end = ends.get(reference);
        return end != null ? end : new Endpoint.Unresolved(reference);
    }

    private static List<Dependency> children(List<Dependency> dependencies) {
        return dependencies == null ? List.of() : dependencies;
    }

    private static List<BomReference> references(List<BomReference> provides) {
        return provides == null ? List.of() : provides;
    }
}
