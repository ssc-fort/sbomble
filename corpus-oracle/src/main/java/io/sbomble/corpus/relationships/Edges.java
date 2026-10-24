package io.sbomble.corpus.relationships;

import io.sbomble.SBOMParser;
import io.sbomble.corpus.Document;
import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Sbom;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * The dependency edges sbomble holds for a document.
 *
 * <p>By the ids sbomble gives the two components, which is what the comparison is made by. A duplicate
 * carries the id of the component it duplicates, so a document that lists one component several times
 * yields one edge per pair of ids however many entries the edge was recorded between -- which is the
 * question: whether the relationship is held, not how often.</p>
 *
 * <p>Which is also why the duplicates are walked and not only the components: a reference to the second
 * entry of a component resolves to the duplicate, and the edge is recorded there. The component it
 * duplicates knows nothing of it, so leaving the duplicates out loses the edge and makes the document
 * look as though sbomble had dropped the relationship.</p>
 *
 * <p>Every component of the model is walked, not only the components the document listed: a reference
 * the document does not declare is resolved to a placeholder, which is in the model and is not an
 * imported component, and an edge sbomble hung off one is an edge sbomble holds. The model is built for
 * this document alone, so everything in it came from this document.</p>
 *
 * <p>The root is walked like any other component. Whether it is the subject of the document decides
 * what sbomble read, which is the components pass; here it is one end an edge can have.</p>
 */
public final class Edges {

    private Edges() {
    }

    /** The edges sbomble holds for this document, empty where it cannot read the document. */
    public static Set<Edge> sbomble(Document document) {
        Set<Edge> edges = new LinkedHashSet<>();
        try {
            DomainModel model = new DomainModel();
            Sbom sbom = new SBOMParser().parse(document.path(), model);
            if (sbom == null) {
                return Set.of();
            }
            for (Component component : model.getComponents().values()) {
                dependencies(component, edges);
            }
            for (Component duplicate : model.getDuplicatedComponents()) {
                dependencies(duplicate, edges);
            }
            dependencies(sbom.getRoot(), edges);
        } catch (Throwable unreadable) {
            return Set.of();
        }
        return edges;
    }

    /** The edges from one component to the components it depends on. */
    private static void dependencies(Component component, Set<Edge> edges) {
        if (component == null) {
            return;
        }
        for (Component dependency : component.getDependencies()) {
            edges.add(new Edge(component.getId(), dependency.getId()));
        }
    }
}
