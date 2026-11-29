package io.sbomble.plugin.upgradeability;

import io.sbomble.model.Component;
import io.sbomble.model.Ids;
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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * How far behind each dependency is: by the kind of semantic version jump between the version the
 * document declares and the latest release upstream.
 *
 * <p>A finding per component, kind <code>major-behind</code>, <code>minor-behind</code>,
 * <code>patch-behind</code> or <code>current</code>, so that the report tables group the work by the kind
 * of upgrade it is.</p>
 *
 * <p>Latest version data is from: the <code>ecosystems</code> component data provider, which
 * {@link #getDependencies()} below declares. <code>data(purl)</code> answers with the ecosyste.ms package
 * record, snake_case keys at the top level, and <code>latest_release_number</code> is the one this reads.
 * A component the provider could not match, or could not be asked about, is reported as
 * <code>unknown-upstream</code> rather than as up to date.</p>
 *
 * <p>Versions are compared on their leading numeric parts, so <code>2.0.16</code> and
 * <code>2.0.16-RC1</code> count as the same release and <code>2.17.2.jre8</code> is read as
 * <code>2.17.2</code>. A version with no leading number -- a date, a commit, a range -- is reported as
 * <code>unparseable-version</code>, because the jump cannot be named without inventing it.</p>
 */
public class UpgradeabilityAnalysis implements Analysis {

    /** The data provider this reads the latest release from. */
    private static final String ECOSYSTEMS = "ecosystems";

    /** The key the provider answers the latest release of a package under. */
    private static final String LATEST = "latest_release_number";

    /**
     * What the provider answers instead of a package record, each with why there is no latest release
     * to compare against. A failed request is worth retrying and an unknown package is not, so they are
     * not reported as the same thing. The <code>status</code> of a record is the state of the package,
     * null for most of them, so it is the value that says there is no record and not the key.
     */
    private static final String STATUS = "status";
    private static final String UNMATCHED = "could not be matched to a package known to ecosyste.ms";
    private static final Map<String,String> NO_RECORD = Map.of(
            "api-error", "the lookup failed upstream, so the latest release is not known yet",
            "candidates", "the lookup matched more than one package, so none of them is this one");

    /** The leading numeric parts of a version, up to three, whatever follows them. */
    private static final Pattern NUMERIC = Pattern.compile("^(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?");

    private static final String MAJOR_BEHIND = "major-behind";
    private static final String MINOR_BEHIND = "minor-behind";
    private static final String PATCH_BEHIND = "patch-behind";
    private static final String CURRENT = "current";
    private static final String UNKNOWN_UPSTREAM = "unknown-upstream";
    private static final String UNPARSEABLE = "unparseable-version";

    /** The kinds in the order the report reads best: the work first, then what could not be judged. */
    private static final List<String> ORDER = List.of(MAJOR_BEHIND, MINOR_BEHIND, PATCH_BEHIND,
            UNKNOWN_UPSTREAM, UNPARSEABLE, CURRENT);

    private static final String FORM_SCHEMA = """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "title": "Upgradeability effort",
              "type": "object",
              "properties": {
                "includeTests": {
                  "type": "boolean",
                  "title": "Include test dependencies",
                  "default": false
                },
                "reportCurrent": {
                  "type": "boolean",
                  "title": "Report components that are already on the latest release",
                  "default": false
                }
              }
            }
            """;

    /** The provider named in {@link #getDependencies()}, as the server hands it over. */
    private ComponentDataProvider ecosystems;

    @Override
    public void resolved(Registry registry) {
        ecosystems = registry.componentData(ECOSYSTEMS).orElse(null);
    }

    /**
     * Nothing to check here. This is called before the services are resolved, so the provider has not been
     * handed over yet and there is nothing to ask about it. What guarantees it is the declaration in
     * {@link #getDependencies()}: a server that does not have the provider does not keep this analysis.
     */
    @Override
    public void available() throws ServiceUnavailableException {
    }

    @Override
    public String id() {
        return "upgradeability";
    }

    @Override
    public String name() {
        return "Upgradeability Effort";
    }

    @Override
    public String about() {
        return "How far behind each dependency is, by the kind of semantic version jump between the "
                + "version the document declares and the latest release the ecosyste.ms provider knows.";
    }

    @Override
    public Version getVersion() {
        return new Version(0, 1, 0);
    }

    /** The ecosyste.ms provider has the latest release of a package; without it there is nothing to compare against. */
    @Override
    public Map<String,Predicate<Version>> getDependencies() {
        return Map.of(ECOSYSTEMS, version -> true);
    }

    @Override
    public String getFormSchema() {
        return FORM_SCHEMA;
    }

    @Override
    public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException {
        if (ecosystems == null) {
            throw new ServiceUnavailableException("the " + ECOSYSTEMS + " component data provider was "
                    + "never handed over, so there is no latest release to compare against");
        }
        Map<String,Object> options = options(form);
        boolean includeTests = Boolean.TRUE.equals(options.get("includeTests"));
        boolean reportCurrent = Boolean.TRUE.equals(options.get("reportCurrent"));

        List<Component> checked = checked(sbom, includeTests);
        Map<String,List<Finding>> byKind = new LinkedHashMap<>();
        for (Component component : checked) {
            Finding finding = jump(component);
            byKind.computeIfAbsent(finding.kind(), kind -> new ArrayList<>()).add(finding);
        }

        List<Finding> findings = new ArrayList<>();
        for (String kind : ORDER) {
            if (CURRENT.equals(kind) && !reportCurrent) {
                continue;
            }
            findings.addAll(byKind.getOrDefault(kind, List.of()));
        }
        return new Result(summary(checked.size(), byKind), findings);
    }

    /** The form, with the defaults the schema states filled in where the client left a key out. */
    private static Map<String,Object> options(Map<String,Object> form) {
        Map<String,Object> options = new LinkedHashMap<>();
        options.put("includeTests", Boolean.FALSE);
        options.put("reportCurrent", Boolean.FALSE);
        if (form != null) {
            options.putAll(form);
        }
        return options;
    }

    /** The components this covers: declared, not duplicated, and tests only if asked. */
    private List<Component> checked(Sbom sbom, boolean includeTests) {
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
     * What it would take to bring this component up to date, as one finding.
     *
     * <p>A provider that is down is left to the caller: it is the same answer for every component after
     * it, and half a report read as a whole document would be wrong. Anything else one component does --
     * a failed lookup, a record without a latest release -- is that component's own answer, and the rest
     * of the report still stands.</p>
     */
    private Finding jump(Component component) throws ServiceUnavailableException {
        String declared = component.getVersion();
        String id = component.getId();
        if (Ids.isPseudoId(id)) {
            return finding(component, UNKNOWN_UPSTREAM, "there is no package id to look up, so the "
                    + "latest release is not known", values(declared, null), Severity.INFO);
        }
        Map<String,Object> data;
        try {
            data = ecosystems.data(id);
        }
        catch (RuntimeException failed) {
            return finding(component, UNKNOWN_UPSTREAM, "the lookup failed, so the latest release is "
                    + "not known: " + failed.getMessage(), values(declared, null), Severity.INFO);
        }
        if (data == null || UNMATCHED.equals(data.get(STATUS))) {
            return finding(component, UNKNOWN_UPSTREAM, "the package is not known upstream, so there "
                    + "is nothing to compare against", values(declared, null), Severity.INFO);
        }
        for (Map.Entry<String,String> noRecord : NO_RECORD.entrySet()) {
            if (data.containsKey(noRecord.getKey())) {
                return finding(component, UNKNOWN_UPSTREAM, noRecord.getValue()
                        + ", so there is nothing to compare against", values(declared, null),
                        Severity.INFO);
            }
        }
        String latest = asString(data.get(LATEST));
        if (latest == null) {
            return finding(component, UNKNOWN_UPSTREAM, "the package is known upstream but has no "
                    + "release recorded, so there is nothing to compare against", values(declared, null),
                    Severity.INFO);
        }
        Version from = numeric(declared);
        Version to = numeric(latest);
        if (from == null || to == null) {
            return finding(component, UNPARSEABLE, "the versions cannot be compared as "
                    + "major.minor.patch, so the size of the jump is not known", values(declared, latest),
                    Severity.WARN);
        }
        if (to.compareTo(from) <= 0) {
            return finding(component, CURRENT, "the declared version is the latest release",
                    values(declared, latest), null);
        }
        if (to.major() > from.major()) {
            return finding(component, MAJOR_BEHIND, "a major release behind, so the upgrade may break "
                    + "what uses it", values(declared, latest), Severity.WARN);
        }
        if (to.minor() > from.minor()) {
            return finding(component, MINOR_BEHIND, "a minor release behind", values(declared, latest),
                    Severity.INFO);
        }
        return finding(component, PATCH_BEHIND, "a patch release behind", values(declared, latest),
                Severity.INFO);
    }

    private static Finding finding(Component component, String kind, String description,
                                   Map<String,Object> values, Severity severity) {
        return new Finding(List.of(component.getId()), kind, component.getName() + ": " + description,
                values, List.of(), severity);
    }

    /** What was measured: the two versions, with the upstream one left out where it is not known. */
    private static Map<String,Object> values(String declared, String latest) {
        Map<String,Object> values = new LinkedHashMap<>();
        values.put("declared", declared == null ? "none" : declared);
        if (latest != null) {
            values.put("latest", latest);
        }
        return values;
    }

    /**
     * The leading <code>major.minor.patch</code> of a version string, with the parts it does not state
     * read as zero, or null where it does not start with a number.
     *
     * <p>The result is held in {@link Version}, the SPI's record for service versions, because it is
     * three ints with an ordering. It is not a package version parser, and a change to it changes this
     * comparison.</p>
     */
    private static Version numeric(String version) {
        if (version == null) {
            return null;
        }
        Matcher parts = NUMERIC.matcher(version.trim());
        if (!parts.find()) {
            return null;
        }
        try {
            return new Version(Integer.parseInt(parts.group(1)), part(parts.group(2)),
                    part(parts.group(3)));
        }
        catch (NumberFormatException tooLong) {
            // a number that does not fit an int is not a version anyone released
            return null;
        }
    }

    private static int part(String group) {
        return group == null ? 0 : Integer.parseInt(group);
    }

    private static String asString(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isEmpty() ? null : text;
    }

    /** What to say before the tables: how much was checked, and how much of it is work. */
    private static String summary(int components, Map<String,List<Finding>> byKind) {
        StringBuilder summary = new StringBuilder();
        summary.append(components).append(components == 1 ? " component checked" : " components checked");
        List<String> written = new ArrayList<>();
        for (String kind : ORDER) {
            int count = byKind.getOrDefault(kind, List.of()).size();
            if (count > 0) {
                written.add(count + " " + kind);
            }
        }
        if (!written.isEmpty()) {
            summary.append(": ").append(String.join(", ", written));
        }
        return summary.append('.').toString();
    }
}
