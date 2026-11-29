package io.sbomble.plugin.minimumelements;

import io.sbomble.model.Component;
import io.sbomble.model.Metadata;
import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.Finding;
import io.sbomble.spi.Result;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Checks a document against the minimum elements for a software bill of materials, and reports the ones
 * missing.
 *
 * <p>The elements are the seventeen data fields of Appendix A of <em>2026 Minimum Elements for a Software
 * Bill of Materials (SBOM)</em>, published by CISA with eighteen co-authoring agencies including NCSC-NZ. Nine are document elements, checked once; eight are component
 * elements, checked on every audited component. The kind of a finding is the element, so the report reads
 * as the element list.</p>
 *
 * <p>It reads only the loaded SBOM and no other data. An
 * element is present if the value is there and not blank. Whether the value is <em>right</em> is not
 * something a document can answer, so a supplier of <code>unknown</code> counts as present. A hash counts
 * only where both the algorithm and the value are there, so those two elements are reported together or
 * not at all.</p>
 *
 * <p>Three elements have no field in SPDX 2.x: <code>sbom-version</code>,
 * <code>sbom-author-signature</code> and <code>sbom-generation-context</code>. For an SPDX document they
 * are reported once as <code>not-expressible</code> rather than as missing.</p>
 *
 * <p><code>component-dependency-relationship</code> is checked as: the document stated at least one
 * relationship.</p>
 *
 * <p>What it does not check: the practices the published document also requires.</p>
 */
public class MinimumElementsAnalysis implements Analysis {

    private static final String SPDX = "SPDX";

    /**
     * The page of the server that explains each element, with a section per kind of finding: a link to
     * {@code SPEC + "#" + kind} opens the section that kind is about. Relative, so it resolves against
     * the server that shows the report.
     */
    private static final String SPEC = "specs/cisa-2026-minimum-elements.html";

    /** The document the elements are taken from, its edition and when it was published. */
    private static final String SOURCES = "Source: [2026 Minimum Elements for a Software Bill of Materials"
            + " (SBOM)](https://www.ncsc.govt.nz/assets/guidance/Documents/2026_cisa_sbom_minimum_elements_508c.pdf),"
            + " CISA and co-authoring agencies, 2026 edition, published July 29, 2026. Each element is explained,"
            + " with CycloneDX and SPDX examples, in [the minimum elements data fields](" + SPEC + ").";

    /** The document elements, in the order of Appendix A, each with the check that it is present. */
    private static final Map<String,Predicate<Sbom>> DOCUMENT = new LinkedHashMap<>();

    /** The component elements, in the order of Appendix A. */
    private static final Map<String,Predicate<Component>> COMPONENT = new LinkedHashMap<>();

    /** What each kind is called in the published list, for the description of a finding. */
    private static final Map<String,String> TITLES = new LinkedHashMap<>();

    /** The elements SPDX 2.x has no field for. */
    private static final Set<String> NOT_IN_SPDX = Set.of("sbom-version", "sbom-author-signature",
            "sbom-generation-context");

    private static final String DEPENDENCY_RELATIONSHIP = "component-dependency-relationship";
    private static final String NOT_EXPRESSIBLE = "not-expressible";

    static {
        document("sbom-author", "SBOM Author", sbom -> any(sbom.getMetadata(),
                new String[] {"metadata", "authors"}, new String[] {"metadata", "manufacturer"},
                new String[] {"creationInfo", "creators"}));
        document("sbom-author-signature", "SBOM Author Signature", sbom -> any(sbom.getMetadata(),
                new String[] {"signature"}));
        document("sbom-data-format-name", "SBOM Data Format Name", sbom -> stated(sbom.getFormat()));
        document("sbom-data-format-version", "SBOM Data Format Version",
                sbom -> stated(sbom.getSpecVersion()));
        document("sbom-generation-context", "SBOM Generation Context", sbom -> any(sbom.getMetadata(),
                new String[] {"metadata", "lifecycles"}));
        document("sbom-timestamp", "SBOM Timestamp", sbom -> stated(sbom.getMetadata().getCreated()));
        document("sbom-tool-name", "SBOM Tool Name", sbom -> tool(sbom, true));
        document("sbom-tool-version", "SBOM Tool Version", sbom -> tool(sbom, false));
        document("sbom-version", "SBOM Version", sbom -> any(sbom.getMetadata(),
                new String[] {"version"}));

        component("component-name", "Component Name", component -> stated(component.getName()));
        component("component-version", "Component Version", component -> stated(component.getVersion()));
        component("component-identifiers", "Component Identifiers",
                component -> property(component, "purl", "cpe", "externalRefs"));
        component("component-hash-algorithm", "Component Hash Algorithm",
                MinimumElementsAnalysis::hashed);
        component("component-hash-value", "Component Hash Value", MinimumElementsAnalysis::hashed);
        component("component-license", "Component License",
                component -> !component.getLicenses().isEmpty());
        component("component-producer", "Component Producer",
                component -> property(component, "supplier", "author", "publisher", "originator"));
        component(DEPENDENCY_RELATIONSHIP, "Component Dependency Relationship",
                component -> !component.getDependencyEdges().isEmpty());
    }

    private static final String FORM_SCHEMA = """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "title": "Minimum element compliance",
              "type": "object",
              "properties": {
                "includeTests": {
                  "type": "boolean",
                  "title": "Include test dependencies",
                  "default": false
                }
              }
            }
            """;

    @Override
    public void available() throws ServiceUnavailableException {
    }

    @Override
    public String id() {
        return "minimum-elements";
    }

    @Override
    public String name() {
        return "Minimum Element Compliance";
    }

    @Override
    public String about() {
        return "Checks a document against the seventeen data fields of the 2026 minimum elements for a "
                + "software bill of materials, and reports the ones missing. It reads the "
                + "document and nothing else.";
    }

    @Override
    public Version getVersion() {
        return new Version(0, 1, 0);
    }

    @Override
    public String getFormSchema() {
        return FORM_SCHEMA;
    }

    @Override
    public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException {
        Map<String,Object> options = options(form);
        boolean includeTests = Boolean.TRUE.equals(options.get("includeTests"));
        boolean spdx = SPDX.equalsIgnoreCase(sbom.getFormat());
        List<Component> audited = audited(sbom, includeTests);

        List<Finding> findings = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        List<String> notExpressible = new ArrayList<>();

        for (Map.Entry<String,Predicate<Sbom>> element : DOCUMENT.entrySet()) {
            if (spdx && NOT_IN_SPDX.contains(element.getKey())) {
                notExpressible.add(element.getKey());
                continue;
            }
            if (!element.getValue().test(sbom)) {
                missing.add(element.getKey());
                findings.add(new Finding(List.of(sbom.getId()), element.getKey(),
                        explained(element.getKey()) + " is missing from the document", Map.of(),
                        List.of(), Severity.ERROR));
            }
        }

        for (Map.Entry<String,Predicate<Component>> element : COMPONENT.entrySet()) {
            if (DEPENDENCY_RELATIONSHIP.equals(element.getKey())) {
                // checked once over the whole document instead: see the class comment
                continue;
            }
            List<String> without = new ArrayList<>();
            for (Component component : audited) {
                if (!element.getValue().test(component)) {
                    without.add(component.getId());
                }
            }
            if (!without.isEmpty()) {
                missing.add(element.getKey());
                findings.add(new Finding(without, element.getKey(), without.size() == 1
                        ? explained(element.getKey()) + " is missing from 1 component"
                        : explained(element.getKey()) + " is missing from " + without.size() + " components",
                        Map.of("components", Integer.valueOf(without.size())), List.of(),
                        Severity.ERROR));
            }
        }

        if (!audited.isEmpty() && !related(audited)) {
            missing.add(DEPENDENCY_RELATIONSHIP);
            findings.add(new Finding(List.of(sbom.getId()), DEPENDENCY_RELATIONSHIP,
                    "the document states no " + link("dependency relationship", DEPENDENCY_RELATIONSHIP)
                            + " at all", Map.of(), List.of(),
                    Severity.ERROR));
        }

        if (!notExpressible.isEmpty()) {
            findings.add(new Finding(List.of(sbom.getId()), NOT_EXPRESSIBLE, notExpressible.size()
                    + " elements " + link("have no field", NOT_EXPRESSIBLE) + " in " + sbom.getFormat() + " "
                    + sbom.getSpecVersion()
                    + ", so they cannot be present", Map.of("elements",
                    String.join(", ", notExpressible)), List.of(), Severity.INFO));
        }
        return new Result(summary(audited.size(), missing, notExpressible) + "\n\n" + SOURCES, findings);
    }

    /** The form, with the defaults the schema states filled in where the client left a key out. */
    private static Map<String,Object> options(Map<String,Object> form) {
        Map<String,Object> options = new LinkedHashMap<>();
        options.put("includeTests", Boolean.FALSE);
        if (form != null) {
            options.putAll(form);
        }
        return options;
    }

    /** The components this covers: declared, not duplicated, and tests only if asked. */
    private List<Component> audited(Sbom sbom, boolean includeTests) {
        List<Component> audited = new ArrayList<>();
        for (Component component : sbom.getImportedComponents()) {
            if (component.isDuplicate() || component.isPlaceholder()) {
                continue;
            }
            if (!includeTests && component.isTest()) {
                continue;
            }
            audited.add(component);
        }
        return audited;
    }

    private static void document(String kind, String title, Predicate<Sbom> present) {
        DOCUMENT.put(kind, present);
        TITLES.put(kind, title);
    }

    private static void component(String kind, String title, Predicate<Component> present) {
        COMPONENT.put(kind, present);
        TITLES.put(kind, title);
    }

    /** What a kind is called in the published list, as a link to the section that explains it. */
    private static String explained(String kind) {
        return link(TITLES.get(kind), kind);
    }

    /** Text as a markdown link to the section of {@link #SPEC} about this kind of finding. */
    private static String link(String text, String kind) {
        return "[" + text + "](" + SPEC + "#" + kind + ")";
    }

    /** Whether the metadata has a value at any of these paths. */
    private static boolean any(Metadata metadata, String[]... paths) {
        for (String[] path : paths) {
            if (stated(metadata.get(path))) {
                return true;
            }
        }
        return false;
    }

    /** Whether a component has a value under any of these document fields. */
    private static boolean property(Component component, String... keys) {
        for (String key : keys) {
            if (stated(component.getProperty(key))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the component has a hash: an entry with both an algorithm and a value, in either the
     * CycloneDX shape (<code>hashes</code>, with <code>alg</code> and <code>content</code>) or the SPDX
     * one (<code>checksums</code>, with <code>algorithm</code> and <code>checksumValue</code>). Both hash
     * elements are this one check, so neither is reported as present while the other is missing.
     */
    private static boolean hashed(Component component) {
        return hashed(component.getProperty("hashes"), "alg", "content")
                || hashed(component.getProperty("checksums"), "algorithm", "checksumValue");
    }

    private static boolean hashed(Object hashes, String algorithm, String value) {
        if (!(hashes instanceof Collection)) {
            return false;
        }
        for (Object entry : (Collection<?>) hashes) {
            if (!(entry instanceof Map)) {
                continue;
            }
            Map<?,?> hash = (Map<?,?>) entry;
            if (stated(hash.get(algorithm)) && stated(hash.get(value))) {
                return true;
            }
        }
        return false;
    }

    /** Whether any tool the document names has a name, or a version where a version is asked for. */
    private static boolean tool(Sbom sbom, boolean byName) {
        for (Metadata.Tool tool : sbom.getMetadata().getTools()) {
            if (stated(byName ? tool.getName() : tool.getVersion())) {
                return true;
            }
        }
        return false;
    }

    /** Whether any of these components states a dependency relationship. */
    private static boolean related(List<Component> audited) {
        for (Component component : audited) {
            if (!component.getDependencyEdges().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /** Whether a value from the document is there at all: present, and not blank or empty. */
    private static boolean stated(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Collection) {
            return !((Collection<?>) value).isEmpty();
        }
        if (value instanceof Map) {
            return !((Map<?,?>) value).isEmpty();
        }
        return !String.valueOf(value).isBlank();
    }

    /** How much is present, and what is not: the first line of the report. */
    private static String summary(int components, List<String> missing, List<String> notExpressible) {
        int elements = DOCUMENT.size() + COMPONENT.size() - notExpressible.size();
        StringBuilder summary = new StringBuilder();
        summary.append(elements - missing.size()).append(" of ").append(elements)
               .append(" minimum elements present over ").append(components)
               .append(components == 1 ? " component." : " components.");
        if (!missing.isEmpty()) {
            summary.append(" Missing: ").append(String.join(", ", missing)).append('.');
        }
        if (!notExpressible.isEmpty()) {
            summary.append(' ').append(notExpressible.size())
                   .append(" more have no field in this format: ")
                   .append(String.join(", ", notExpressible)).append('.');
        }
        return summary.toString();
    }
}
