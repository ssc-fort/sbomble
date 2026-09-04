/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.model.Index;
import io.sbomble.model.Node;
import io.sbomble.spi.LicenseDataProvider;

/**
 * Provides the properties a license has in the SBOM document that is loaded. The id is the short name of
 * the license, the id the license API addresses a license by.
 *
 * @author jens dietrich
 */
public class SbomLicenseDataProvider extends SbomDataProvider implements LicenseDataProvider {


    @Override
    Node node(Index index, String id) {
        return index.getLicense(id);
    }
}
