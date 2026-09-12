/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.api.Nodes;
import io.sbomble.model.Component;
import io.sbomble.model.Index;
import java.util.function.Supplier;
import io.sbomble.model.License;
import io.sbomble.model.Node;
import io.sbomble.spi.ComponentDataProvider;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the SBOM document that is loaded says about a component: the fields it records for it, the
 * licenses and vulnerabilities it attaches to it, what it depends on, and how often the document lists
 * it.
 *
 * <p>The id is a purl or a CPE, the id the component API addresses a component by. A component the
 * document lists more than once is answered by the component the duplicates belong to, so the fields are
 * those of the entry the model made the canonical one.</p>
 *
 * <p>The components this one is related to are referenced by their id: the details of a related component
 * are what the component API returns for that id. The other direction of the dependency relationship is
 * not answered -- a document states which components a component depends on, and who depends on it is
 * something sbomble works out.</p>
 *
 * @author jens dietrich
 */
public class SbomComponentDataProvider extends SbomDataProvider implements ComponentDataProvider {

    public SbomComponentDataProvider(Supplier<Index> index) {
        super(index);
    }

    @Override
    Node node(Index index, String id) {
        Component component = index.getComponent(id);
        return component == null ? null : component.getCanonicalComponent();
    }

    @Override
    void relationships(Index index, Node node, Map<String,Object> data) {
        Component component = (Component) node;

        List<Map<String,Object>> licenses = new ArrayList<>();
        for (License license : Nodes.collectLicenses(component)) {
            licenses.add(Nodes.licenseReference(license));
        }
        data.put("licenses", licenses);
        data.put("vulnerabilities",
                Nodes.idsOfVulnerabilities(Nodes.collectVulnerabilities(component)));

        List<String> dependencies = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component dependency : component.getDependencies()) {
            Component target = dependency.getCanonicalComponent();
            if (seen.add(target.getId())) {
                dependencies.add(target.getId());
            }
        }
        data.put("dependencies", dependencies);

        // how often the document lists this component. The duplicates themselves are not listed here:
        // they share the id of the component they duplicate, so the count is all there is to say. The
        // tree API reports them with their fields, in the place the document put them.
        data.put("duplicateCount", Integer.valueOf(component.getDuplicateCount()));
    }
}
