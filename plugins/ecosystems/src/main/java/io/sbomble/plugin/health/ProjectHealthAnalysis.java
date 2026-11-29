package io.sbomble.plugin.health;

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

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Project health metrics for the components of an SBOM: how maintained each dependency looks, rather than
 * what it declares about itself.
 *
 * <p>A measurement per component -- a finding with no severity -- carrying what the ecosyste.ms packages
 * API answers for it, and a problem finding where something crosses a line: no release in as many months
 * as the form states, an archived repository, or a package with no maintainers.</p>
 *
 * <p>The advisories are reported separately, and not as a problem. They are attached to the package over
 * its whole life and carry no version range in what the provider passes through, so a package can show
 * twelve of them while none applies to the version the document declares -- log4j-core 2.23.1 carries
 * Log4Shell and two Log4j 1.x advisories that way. What applies to the declared version is the
 * document's own vulnerability list, which the server already reports; this count is a measure of how
 * much security history the project has.</p>
 *
 * <p>Where the metrics come from: the <code>ecosystems</code> component data provider, which
 * {@link #getDependencies()} below declares. <code>data(purl)</code> answers with the package record,
 * snake_case keys at the top level: <code>latest_release_published_at</code> and
 * <code>first_release_published_at</code> (how long since a release, how long the project has existed),
 * <code>versions_count</code>, <code>maintainers</code>, <code>dependent_repos_count</code> and
 * <code>dependent_packages_count</code> (how much depends on it), <code>advisories</code>, and the
 * repository metrics the provider copies up from <code>repo_metadata</code> --
 * <code>stargazers_count</code>, <code>forks_count</code>, <code>open_issues_count</code>. Whether the
 * repository is archived stays nested, in <code>repo_metadata</code>.</p>
 *
 * <p>The <code>maintainers</code> field is <code>n/a</code> for ecosystems that publish by signature
 * rather than by named accounts -- maven, go, actions -- with the reason beside it under
 * <code>maintainers.note</code>. That is not an unmaintained project and is not reported as one.</p>
 *
 * <p>A component the provider could not match, or could not be asked about, is reported as
 * <code>unknown-upstream</code>: no metrics, and no health problem either.</p>
 */
public class ProjectHealthAnalysis implements Analysis {

    /** The data provider the metrics are read from. */
    private static final String ECOSYSTEMS = "ecosystems";

    private static final String LATEST_RELEASE = "latest_release_published_at";
    private static final String FIRST_RELEASE = "first_release_published_at";
    private static final String VERSIONS = "versions_count";
    private static final String MAINTAINERS = "maintainers";
    private static final String MAINTAINERS_NOT_APPLICABLE = "n/a";
    private static final String DEPENDENT_REPOS = "dependent_repos_count";
    private static final String DEPENDENT_PACKAGES = "dependent_packages_count";
    private static final String ADVISORIES = "advisories";
    private static final String STARS = "stargazers_count";
    private static final String REPO_METADATA = "repo_metadata";
    private static final String ARCHIVED = "archived";

    /**
     * The keys the provider answers with instead of a package record, each with why there is no record.
     * They are told apart because a failed request and an unknown package are not the same thing: the
     * first is worth retrying, the second is not. A record of its own is never one of these.
     */
    private static final Map<String,String> NO_RECORD = Map.of(
            "api-error", "the lookup failed upstream, so nothing is known yet",
            "candidates", "the lookup matched more than one package, so none of them is this one");

    /**
     * What the provider says under <code>status</code> where an id matched no package. A record carries
     * that key too -- ecosyste.ms states the state of the package under it, null for most of them -- so
     * it is the value that says there is no record, not the key.
     */
    private static final String STATUS = "status";
    private static final String UNMATCHED = "could not be matched to a package known to ecosyste.ms";

    private static final String HEALTH = "health";
    private static final String STALE = "stale";
    private static final String ARCHIVED_REPOSITORY = "archived-repository";
    private static final String UNMAINTAINED = "unmaintained";
    private static final String ADVISED_AGAINST = "package-advisories";
    private static final String UNKNOWN_UPSTREAM = "unknown-upstream";

    /** The kinds in the order the report reads best: the problems first, the measurements last. */
    private static final List<String> ORDER = List.of(STALE, ARCHIVED_REPOSITORY, UNMAINTAINED,
            ADVISED_AGAINST, UNKNOWN_UPSTREAM, HEALTH);

    private static final String FORM_SCHEMA = """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "type": "object",
              "properties": {
                "includeTests": {
                  "type": "boolean",
                  "title": "Include test dependencies",
                  "default": false
                },
                "staleAfterMonths": {
                  "type": "number",
                  "title": "Report a project with no release in this many months",
                  "minimum": 1,
                  "default": 18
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
        return "project-health";
    }

    @Override
    public String name() {
        return "Project Health";
    }

    @Override
    public String about() {
        return "Project health metrics for the components of an SBOM, from the data the ecosyste.ms "
                + "plugin provides: how long since a release, how much depends on it, whether anyone "
                + "maintains it, and what is advised against it.";
    }

    @Override
    public Version getVersion() {
        return new Version(0, 1, 0);
    }

    /** Every metric it reports comes from the ecosyste.ms provider. */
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
            // the server would not have kept this analysis, so this is a server that does not call
            // resolved rather than a missing provider
            throw new ServiceUnavailableException("the " + ECOSYSTEMS + " component data provider was "
                    + "never handed over, so there are no metrics to report");
        }
        Map<String,Object> options = options(form);
        boolean includeTests = Boolean.TRUE.equals(options.get("includeTests"));
        long staleAfter = months(options.get("staleAfterMonths"));

        List<Component> measured = measured(sbom, includeTests);
        Map<String,List<Finding>> byKind = new LinkedHashMap<>();
        for (Component component : measured) {
            for (Finding finding : health(component, staleAfter)) {
                byKind.computeIfAbsent(finding.kind(), kind -> new ArrayList<>()).add(finding);
            }
        }

        List<Finding> findings = new ArrayList<>();
        for (String kind : ORDER) {
            findings.addAll(byKind.getOrDefault(kind, List.of()));
        }
        return new Result(summary(measured.size(), byKind), findings);
    }

    /** The form, with the defaults the schema states filled in where the client left a key out. */
    private static Map<String,Object> options(Map<String,Object> form) {
        Map<String,Object> options = new LinkedHashMap<>();
        options.put("includeTests", Boolean.FALSE);
        options.put("staleAfterMonths", Integer.valueOf(18));
        if (form != null) {
            options.putAll(form);
        }
        return options;
    }

    /** The components this measures: declared, not duplicated, and tests only if asked. */
    private List<Component> measured(Sbom sbom, boolean includeTests) {
        List<Component> measured = new ArrayList<>();
        for (Component component : sbom.getImportedComponents()) {
            if (component.isDuplicate() || component.isPlaceholder()) {
                continue;
            }
            if (!includeTests && component.isTest()) {
                continue;
            }
            measured.add(component);
        }
        return measured;
    }

    /**
     * What is known about the health of one component: the measurement, and a problem for each line it
     * crosses.
     *
     * <p>A provider that is down is left to the caller: it is the same answer for every component after
     * it. A component whose own lookup failed is reported as unknown, and the rest of the report still
     * stands.</p>
     */
    private List<Finding> health(Component component, long staleAfter) throws ServiceUnavailableException {
        String id = component.getId();
        if (Ids.isPseudoId(id)) {
            return List.of(unknown(component, "there is no package id to look up"));
        }
        Map<String,Object> data;
        try {
            data = ecosystems.data(id);
        }
        catch (RuntimeException failed) {
            return List.of(unknown(component, "the lookup failed: " + failed.getMessage()));
        }
        if (data == null || data.isEmpty()) {
            return List.of(unknown(component, "the provider answered nothing"));
        }
        if (UNMATCHED.equals(data.get(STATUS))) {
            return List.of(unknown(component, "the package is not known upstream"));
        }
        for (Map.Entry<String,String> noRecord : NO_RECORD.entrySet()) {
            if (data.containsKey(noRecord.getKey())) {
                return List.of(unknown(component, noRecord.getValue()));
            }
        }

        List<Finding> findings = new ArrayList<>();
        Long since = monthsSince(asString(data.get(LATEST_RELEASE)));
        findings.add(measurement(component, data, since));

        if (since != null && since > staleAfter) {
            findings.add(problem(component, STALE, "no release in " + since + " months", "lastRelease",
                    describe(data.get(LATEST_RELEASE))));
        }
        if (Boolean.TRUE.equals(archived(data))) {
            findings.add(problem(component, ARCHIVED_REPOSITORY, "the repository is archived, so no "
                    + "release is coming", ARCHIVED, Boolean.TRUE));
        }
        if (unmaintained(data)) {
            findings.add(problem(component, UNMAINTAINED, "the registry names no maintainer for it",
                    MAINTAINERS, Integer.valueOf(0)));
        }
        int advisories = count(data.get(ADVISORIES));
        if (advisories > 0) {
            // against the package over its whole life, not against the declared version: the entries
            // carry no version range, so there is nothing to filter them by. What applies to this
            // version is the document's own vulnerability list
            findings.add(new Finding(List.of(id), ADVISED_AGAINST, component.getName() + ": "
                    + (advisories == 1 ? "1 advisory" : advisories + " advisories")
                    + " against the package, over all its versions", values("advisories",
                    Integer.valueOf(advisories)), List.of(), Severity.INFO));
        }
        return findings;
    }

    /** The metrics themselves: a finding with no severity, because nothing about it is a judgement. */
    private static Finding measurement(Component component, Map<String,Object> data, Long since) {
        Map<String,Object> values = new LinkedHashMap<>();
        values.put("lastRelease", describe(data.get(LATEST_RELEASE)));
        values.put("monthsSince", since == null ? "unknown" : Long.valueOf(since));
        values.put("firstRelease", describe(data.get(FIRST_RELEASE)));
        values.put("releases", describe(data.get(VERSIONS)));
        values.put("maintainers", maintainers(data));
        values.put("dependentRepos", describe(data.get(DEPENDENT_REPOS)));
        values.put("dependentPackages", describe(data.get(DEPENDENT_PACKAGES)));
        values.put("stars", describe(data.get(STARS)));
        values.put("advisories", Integer.valueOf(count(data.get(ADVISORIES))));
        return new Finding(List.of(component.getId()), HEALTH, component.getName()
                + ": what is known about how maintained it is", values, List.of(), null);
    }

    private static Finding problem(Component component, String kind, String description, String key,
                                   Object value) {
        return new Finding(List.of(component.getId()), kind, component.getName() + ": " + description,
                values(key, value), List.of(), Severity.WARN);
    }

    private static Map<String,Object> values(String key, Object value) {
        Map<String,Object> values = new LinkedHashMap<>();
        values.put(key, value);
        return values;
    }

    private static Finding unknown(Component component, String why) {
        return new Finding(List.of(component.getId()), UNKNOWN_UPSTREAM, component.getName() + ": " + why
                + ", so there are no metrics for it", Map.of(), List.of(), Severity.INFO);
    }

    /**
     * Whether the registry names no maintainer for this package. The <code>n/a</code> the provider sets
     * for an ecosystem that has no maintainer accounts is not an answer about the project, so it is not
     * one of these.
     */
    private static boolean unmaintained(Map<String,Object> data) {
        Object maintainers = data.get(MAINTAINERS);
        if (maintainers == null) {
            return false;
        }
        if (maintainers instanceof Collection) {
            return ((Collection<?>) maintainers).isEmpty();
        }
        return false;
    }

    /** The number of maintainers, or <code>n/a</code> where the ecosystem does not have the concept. */
    private static Object maintainers(Map<String,Object> data) {
        Object maintainers = data.get(MAINTAINERS);
        if (maintainers instanceof Collection) {
            return Integer.valueOf(((Collection<?>) maintainers).size());
        }
        if (MAINTAINERS_NOT_APPLICABLE.equals(maintainers)) {
            return MAINTAINERS_NOT_APPLICABLE;
        }
        return "unknown";
    }

    /** Whether the repository is archived, out of the nested repository metadata, or null if not stated. */
    private static Boolean archived(Map<String,Object> data) {
        Object repo = data.get(REPO_METADATA);
        if (repo instanceof Map) {
            Object archived = ((Map<?,?>) repo).get(ARCHIVED);
            if (archived instanceof Boolean) {
                return (Boolean) archived;
            }
        }
        return null;
    }

    /** How many months ago an instant was, or null where it is absent or not an instant. */
    private static Long monthsSince(String when) {
        if (when == null) {
            return null;
        }
        try {
            LocalDate then = Instant.parse(when).atZone(ZoneOffset.UTC).toLocalDate();
            return Long.valueOf(ChronoUnit.MONTHS.between(then, LocalDate.now(ZoneOffset.UTC)));
        }
        catch (DateTimeParseException notAnInstant) {
            return null;
        }
    }

    /** The staleness threshold the form states, or 18 months where it states nothing usable. */
    private static long months(Object stated) {
        if (stated instanceof Number && ((Number) stated).longValue() >= 1) {
            return ((Number) stated).longValue();
        }
        return 18;
    }

    private static int count(Object value) {
        return value instanceof Collection ? ((Collection<?>) value).size() : 0;
    }

    /** A value as the report can print it: the number or string it is, or <code>unknown</code>. */
    private static Object describe(Object value) {
        if (value instanceof Number) {
            return value;
        }
        String text = asString(value);
        return text == null ? "unknown" : text;
    }

    private static String asString(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isEmpty() ? null : text;
    }

    /** What to say before the tables: how much was measured, and what came out of it. */
    private static String summary(int components, Map<String,List<Finding>> byKind) {
        StringBuilder summary = new StringBuilder();
        summary.append(components).append(components == 1 ? " component measured" : " components measured");
        List<String> written = new ArrayList<>();
        for (String kind : ORDER) {
            if (HEALTH.equals(kind)) {
                continue;
            }
            int count = byKind.getOrDefault(kind, List.of()).size();
            if (count > 0) {
                written.add(count + " " + kind);
            }
        }
        if (written.isEmpty()) {
            return summary.append(", nothing to report about any of them.").toString();
        }
        return summary.append(": ").append(String.join(", ", written)).append('.').toString();
    }
}
