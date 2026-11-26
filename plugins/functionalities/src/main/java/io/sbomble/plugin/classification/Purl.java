/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import java.util.Map;

/** Versioned package coordinates; qualifiers select the artifact rather than being discarded. */
record Purl(String type, String namespace, String name, String version,
            Map<String, String> qualifiers, String canonical) {
    static Purl parse(String id) {
        try {
            var purl = new PackageURL(id.trim());
            return new Purl(purl.getType(), purl.getNamespace(), purl.getName(), purl.getVersion(),
                    purl.getQualifiers() == null ? Map.of() : Map.copyOf(purl.getQualifiers()), purl.canonicalize());
        } catch (MalformedPackageURLException | IllegalArgumentException exception) {
            return null;
        }
    }
}
