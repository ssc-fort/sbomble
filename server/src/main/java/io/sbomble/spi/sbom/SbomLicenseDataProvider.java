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
import io.sbomble.spi.LicenseDataProvider;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the SBOM document that is loaded says about a license: the fields it records for it, and the
 * components it licenses. The id is the short name of the license, the id the license API addresses a
 * license by.
 *
 * <p>A license the document names has that name here; one the document only names by its id has no name,
 * because the id it is known by is not a name the document gave it.</p>
 *
 * @author jens dietrich
 */
public class SbomLicenseDataProvider extends SbomDataProvider implements LicenseDataProvider {

    public SbomLicenseDataProvider(Supplier<Index> index) {
        super(index);
    }

    @Override
    Node node(Index index, String id) {
        return index.getLicense(id);
    }

    @Override
    void relationships(Index index, Node node, Map<String,Object> data) {
        List<Map<String,Object>> components = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Component component : ((License) node).getComponents()) {
            Component canonical = component.getCanonicalComponent();
            if (seen.add(canonical.getId())) {
                components.add(Nodes.componentReference(canonical));
            }
        }
        data.put("components", components);
    }
}
