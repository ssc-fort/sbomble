/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.model.Component;
import io.sbomble.model.Index;
import io.sbomble.model.Node;
import io.sbomble.spi.ComponentDataProvider;

/**
 * Provides the properties a component has in the SBOM document that is loaded.
 *
 * <p>The id is a purl or a CPE, the id the component API addresses a component by. A component that the
 * document lists more than once is answered by the component the duplicates belong to, so the properties
 * are those of the entry the model made the canonical one.</p>
 *
 * @author jens dietrich
 */
public class SbomComponentDataProvider extends SbomDataProvider implements ComponentDataProvider {


    @Override
    Node node(Index index, String id) {
        Component component = index.getComponent(id);
        return component == null ? null : component.getCanonicalComponent();
    }
}
