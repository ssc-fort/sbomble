package io.sbomble.corpus.licenses;

import com.fasterxml.jackson.databind.JsonNode;
import io.sbomble.sbom.Json;

import java.util.ArrayList;
import java.util.List;

/** The license values of a document, from the places sbomble reads a license from. */
public final class LicenseValues {

    private LicenseValues() {
    }

    /** The values of a CycloneDX document, in the order it writes them. */
    public static List<LicenseValue> cycloneDx(JsonNode bom) {
        List<LicenseValue> values = new ArrayList<>();
        components(Json.array(bom, "components"), values);
        licenses(Json.child(Json.child(bom, "metadata"), "component"), values);
        return values;
    }

    /**
     * The values of an SPDX document, which are the two license fields of a package. What a file or a
     * snippet is licensed under is not read into the model, and neither is the license of the document
     * itself, so neither is a value this reports on.
     */
    public static List<LicenseValue> spdx(JsonNode document) {
        List<LicenseValue> values = new ArrayList<>();
        for (JsonNode node : Json.array(document, "packages")) {
            add(values, Field.SPDX_LICENSE_CONCLUDED, text(node, "licenseConcluded"));
            add(values, Field.SPDX_LICENSE_DECLARED, text(node, "licenseDeclared"));
        }
        return values;
    }

    /** The licenses of every component, and of the components nested in it. */
    private static void components(List<JsonNode> components, List<LicenseValue> values) {
        for (JsonNode component : components) {
            licenses(component, values);
            components(Json.array(component, "components"), values);
        }
    }

    /**
     * The values of a licenses array. The id and the name are kept apart because the standard means
     * only the id to be an identifier, so a name the license list does not hold is not a defect.
     */
    private static void licenses(JsonNode holder, List<LicenseValue> values) {
        for (JsonNode entry : Json.array(holder, "licenses")) {
            JsonNode license = Json.child(entry, "license");
            add(values, Field.CDX_LICENSE_ID, text(license, "id"));
            add(values, Field.CDX_LICENSE_NAME, text(license, "name"));
            add(values, Field.CDX_EXPRESSION, text(entry, "expression"));
        }
    }

    private static void add(List<LicenseValue> values, Field field, String text) {
        if (text != null) {
            values.add(new LicenseValue(field, text));
        }
    }

    /**
     * The value a field holds, as written, or null where it holds none. A field written empty is a
     * value: it is what a tool said about a license, and {@code Json.text} would report it as absent.
     */
    private static String text(JsonNode parent, String field) {
        JsonNode node = Json.child(parent, field);
        return node != null && node.isValueNode() ? node.asText() : null;
    }
}
