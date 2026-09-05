/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.example;

import io.sbomble.spi.ComponentDataProvider;

/**
 * An example provider of extra information about a component. The id it is asked about is a purl or a
 * CPE, which is what a real provider would look up.
 *
 * @author jens dietrich
 */
public class ExampleComponentDataProvider extends ExampleDataProvider implements ComponentDataProvider {

    @Override
    public String id() {
        return "dummy-comp";
    }

    /** Short: it heads this provider's block in the client, beside the other providers. */
    @Override
    public String name() {
        return "Example SBOM Enrichment Plugin for Components";
    }

    @Override
    public String about() {
        return "An example plugin. It makes its answers up, and is here to show what a plugin looks "
                + "like and that one loaded from the extensions directory is asked like any other.";
    }
}
