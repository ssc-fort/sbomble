package io.sbomble.plugin.reproducibility;

import io.sbomble.model.Component;
import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Finding;
import io.sbomble.spi.Registry;
import io.sbomble.spi.Result;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Whether each component of an SBOM has been rebuilt from source by
 * <a href="https://github.com/jvm-repo-rebuild/reproducible-central">Reproducible Central</a>, and whether
 * the rebuild reproduced the artifact that was published.
 *
 * <p>Where the data comes from: the <code>reproducible-central</code> component data provider, which
 * {@link #getDependencies()} declares. For a component it answers <code>attempted</code> (whether a rebuild
 * was compared with the published artifact) and, where attempted, <code>succeeded</code> (whether the
 * rebuild reproduced it), with the comparison record it read that from.</p>
 *
 * <p>One finding per component, of one of three kinds:</p>
 * <ul>
 *   <li><code>not-reproduced</code>, a warning: rebuilt, and the rebuild differs from what was
 *       published;</li>
 *   <li><code>reproduced</code>, information: rebuilt, and the rebuild is identical to what was
 *       published;</li>
 *   <li><code>not-checked</code>, information: not rebuilt. This includes every component that is not a
 *       Maven artifact, since Reproducible Central only rebuilds Maven artifacts; the provider then says
 *       why under <code>note</code>, and the finding repeats it.</li>
 * </ul>
 *
 * <p>A component that was not rebuilt is not a problem: it says nothing either way about whether it would
 * reproduce.</p>
 */
public class ReproducibilityAnalysis implements Analysis {

    /** The data provider the rebuilds are read from. */
    private static final String REPRODUCIBLE_CENTRAL = "reproducible-central";

    private static final String ATTEMPTED = "attempted";
    private static final String SUCCEEDED = "succeeded";
    private static final String FILE = "file";
    private static final String RECORD = "record";
    private static final String NOTE = "note";
    private static final String SOURCE_URL = "sbomble.source.url";
    private static final String SOURCE_VERSION = "sbomble.source.version";

    static final String NOT_REPRODUCED = "not-reproduced";
    static final String REPRODUCED = "reproduced";
    static final String NOT_CHECKED = "not-checked";

    /** The kinds in the order the report reads best: the problem first. */
    private static final List<String> ORDER = List.of(NOT_REPRODUCED, REPRODUCED, NOT_CHECKED);

    private static final String FORM_SCHEMA = """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "title": "Reproducibility",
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

    /** The provider named in {@link #getDependencies()}, as the server hands it over. */
    private ComponentDataProvider rebuilds;

    @Override
    public void resolved(Registry registry) {
        rebuilds = registry.componentData(REPRODUCIBLE_CENTRAL).orElse(null);
    }

    /**
     * Nothing to check here: this is called before the services are resolved. What guarantees the provider
     * is the declaration in {@link #getDependencies()}: a server without it does not keep this analysis.
     */
    @Override
    public void available() throws ServiceUnavailableException {
    }

    @Override
    public String id() {
        return "reproducibility";
    }

    @Override
    public String name() {
        return "Reproducibility";
    }

    @Override
    public String about() {
        return "Whether each component has been rebuilt from source by Reproducible Central, and whether "
                + "the rebuild reproduced the published artifact. Only Maven artifacts are rebuilt there.";
    }

    @Override
    public Version getVersion() {
        return new Version(0, 1, 0);
    }

    /** Every rebuild it reports comes from the reproducible-central provider. */
    @Override
    public Map<String,Predicate<Version>> getDependencies() {
        return Map.of(REPRODUCIBLE_CENTRAL, version -> true);
    }

    @Override
    public String getFormSchema() {
        return FORM_SCHEMA;
    }

    @Override
    public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException {
        if (rebuilds == null) {
            // the server would not have kept this analysis, so this is a server that does not call
            // resolved rather than a missing provider
            throw new ServiceUnavailableException("the " + REPRODUCIBLE_CENTRAL + " component data provider "
                    + "was never handed over, so there are no rebuilds to report");
        }
        boolean includeTests = Boolean.TRUE.equals(options(form).get("includeTests"));

        List<Component> checked = checked(sbom, includeTests);
        Map<String,List<Finding>> byKind = new LinkedHashMap<>();
        for (Component component : checked) {
            Finding finding = rebuild(component);
            byKind.computeIfAbsent(finding.kind(), kind -> new ArrayList<>()).add(finding);
        }

        List<Finding> findings = new ArrayList<>();
        for (String kind : ORDER) {
            findings.addAll(byKind.getOrDefault(kind, List.of()));
        }
        return new Result(summary(checked.size(), byKind), findings);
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
    private static List<Component> checked(Sbom sbom, boolean includeTests) {
        List<Component> checked = new ArrayList<>();
        for (Component component : sbom.getImportedComponents()) {
            if (component.isDuplicate() || component.isPlaceholder()) {
                continue;
            }
            if (!includeTests && component.isTest()) {
                continue;
            }
            checked.add(component);
        }
        return checked;
    }

    /**
     * What Reproducible Central says about one component.
     *
     * <p>A provider that is down is left to the caller: it is the same answer for every component after it.
     * A component whose own lookup failed is reported as not checked, and the rest of the report stands.</p>
     */
    private Finding rebuild(Component component) throws ServiceUnavailableException {
        Map<String,Object> data;
        try {
            data = rebuilds.data(component.getId());
        }
        catch (RuntimeException failed) {
            // the cause is for whoever runs the server, not for the reader of the report
            getLogger(getClass()).warn("the Reproducible Central lookup for {} failed", component.getId(),
                    failed);
            return notChecked(component, "the lookup failed");
        }
        if (data == null || !Boolean.TRUE.equals(data.get(ATTEMPTED))) {
            Object note = data == null ? null : data.get(NOTE);
            return notChecked(component, note == null ? "Reproducible Central has not rebuilt this version"
                    : String.valueOf(note));
        }

        // a value the provider did not give is left out, rather than written as "null"
        Map<String,Object> values = new LinkedHashMap<>();
        Object file = data.get(FILE);
        if (file != null) {
            values.put(FILE, String.valueOf(file));
        }
        Object record = data.get(RECORD);
        if (record != null) {
            values.put(RECORD, recordUrl(data, String.valueOf(record)));
        }
        if (Boolean.TRUE.equals(data.get(SUCCEEDED))) {
            return new Finding(List.of(component.getId()), REPRODUCED, label(component)
                    + ": rebuilt from source, and identical to the published artifact", values, List.of(),
                    Severity.INFO);
        }
        return new Finding(List.of(component.getId()), NOT_REPRODUCED, label(component)
                + ": rebuilt from source, and different from the published artifact", values, List.of(),
                Severity.WARN);
    }

    private static Finding notChecked(Component component, String why) {
        Map<String,Object> values = new LinkedHashMap<>();
        values.put("reason", why);
        return new Finding(List.of(component.getId()), NOT_CHECKED, label(component)
                + ": not rebuilt, so whether it reproduces is not known", values, List.of(), Severity.INFO);
    }

    /**
     * Where the comparison record can be read: the record's path at the commit of Reproducible Central the
     * provider's index was built from, or just the path where the provider does not say which repository
     * and commit.
     */
    private static String recordUrl(Map<String,Object> data, String record) {
        Object url = data.get(SOURCE_URL);
        Object commit = data.get(SOURCE_VERSION);
        if (url == null || commit == null) {
            return record;
        }
        return url + "/blob/" + commit + "/" + record;
    }
    /** The component as a reader knows it: its name and version, or its id where it has no name. */
    private static String label(Component component) {
        String name = component.getName();
        if (name == null || name.isBlank()) {
            return component.getId();
        }
        String version = component.getVersion();
        return version == null || version.isBlank() ? name : name + "@" + version;
    }

    /** How many components were covered, and how many of each kind: the first line of the report. */
    private static String summary(int components, Map<String,List<Finding>> byKind) {
        return components + (components == 1 ? " component" : " components") + ": "
                + count(byKind, REPRODUCED) + " reproduced, "
                + count(byKind, NOT_REPRODUCED) + " not reproduced, "
                + count(byKind, NOT_CHECKED) + " not checked.";
    }

    private static int count(Map<String,List<Finding>> byKind, String kind) {
        return byKind.getOrDefault(kind, List.of()).size();
    }
}
