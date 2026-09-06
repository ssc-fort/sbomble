/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.example;

import io.sbomble.spi.LicenseDataProvider;

/**
 * An example provider of extra information about a license. The id it is asked about is the short name
 * of the license.
 *
 * @author jens dietrich
 */
public class ExampleLicenseDataProvider extends ExampleDataProvider implements LicenseDataProvider {

    @Override
    public String id() {
        return "dummy-lic";
    }

    @Override
    public String name() {
        return "Example SBOM Enrichment Plugin for Licenses";
    }

    @Override
    public String about() {
        return "An example plugin. It makes its answers up, and is here to show what a plugin looks "
                + "like and that one loaded from the extensions directory is asked like any other.";
    }
}
