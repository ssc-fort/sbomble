/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.sbom.SBOMParseException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.HashSet;
import java.util.Set;

/**
 * Access to the SBOMs in src/test/resources/sboms, see src/test/resources/testdata.md.
 *
 * @author jens dietrich
 */
public final class TestResources {

    public static final String FLASK_CYCLONEDX_JSON = "flask-cyclonedx-1.6.json";
    public static final String FLASK_CYCLONEDX_XML = "flask-cyclonedx-1.6.xml";
    public static final String DEMO_APP_CYCLONEDX_JSON = "demo-app-cyclonedx-1.6.json";
    public static final String DUPLICATES_CYCLONEDX_JSON = "duplicates-cyclonedx-1.6.json";
    public static final String VULNERABILITIES_CYCLONEDX_JSON = "vulnerabilities-cyclonedx-1.6.json";
    public static final String DALEQ_CYCLONEDX_JSON = "daleq-cyclonedx-1.6.json";
    public static final String YAMF_CYCLONEDX_JSON = "yamf-cyclonedx-1.7.json";
    public static final String FLASK_SPDX_JSON = "flask-spdx-2.3.json";
    public static final String DUPLICATES_SPDX_JSON = "duplicates-spdx-2.3.json";

    /** All SBOMs in src/test/resources/sboms. */
    public static final java.util.List<String> ALL = java.util.Collections.unmodifiableList(
            java.util.Arrays.asList(FLASK_CYCLONEDX_JSON, FLASK_CYCLONEDX_XML, DEMO_APP_CYCLONEDX_JSON,
                    DUPLICATES_CYCLONEDX_JSON, VULNERABILITIES_CYCLONEDX_JSON, DALEQ_CYCLONEDX_JSON,
                    YAMF_CYCLONEDX_JSON, FLASK_SPDX_JSON, DUPLICATES_SPDX_JSON));

    private TestResources() {}

    /** The content of an SBOM in src/test/resources/sboms. */
    public static byte[] load(String name) {
        try (InputStream input = TestResources.class.getResourceAsStream("/sboms/" + name)) {
            if (input == null) {
                throw new IllegalArgumentException("no such test resource: sboms/" + name);
            }
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = input.read(chunk)) != -1) {
                buffer.write(chunk, 0, read);
            }
            return buffer.toByteArray();
        } catch (IOException x) {
            throw new UncheckedIOException(x);
        }
    }

    /** Imports an SBOM into a new domain model. */
    public static DomainModel model(String name) throws SBOMParseException {
        DomainModel model = new DomainModel();
        new SBOMParser().parse(load(name), name, model);
        return model;
    }

    /** The components that can be reached from a component by following dependency relationships. */
    public static Set<Component> reachable(Component component) {
        Set<Component> visited = new HashSet<>();
        collect(component, visited);
        return visited;
    }

    private static void collect(Component component, Set<Component> visited) {
        if (component == null || !visited.add(component)) {
            return;
        }
        for (Component dependency : component.getDependencies()) {
            collect(dependency, visited);
        }
    }
}
