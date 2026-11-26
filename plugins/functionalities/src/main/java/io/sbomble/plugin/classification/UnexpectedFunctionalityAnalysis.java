/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.model.Component;
import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Context;
import io.sbomble.spi.Finding;
import io.sbomble.spi.Registry;
import io.sbomble.spi.Result;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;
import org.sscfort.functmapping.classifier.FunctionalityCategory;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/** Reviews dependencies for functionality the user has explicitly marked as unexpected. */
public final class UnexpectedFunctionalityAnalysis implements Analysis {
    public static final String ID = "unexpected-functionalities";
    public static final String CATEGORIES = "categories";
    public static final String INCLUDE_TESTS = "includeTests";
    public static final String UNEXPECTED = "unexpected-functionality";
    public static final String UNASSESSED = "functionality-unassessed";
    private static final String PROVIDER_ID = ComponentClassificationProvider.class.getName();
    private static final List<String> LABELS = Arrays.stream(FunctionalityCategory.values())
            .map(FunctionalityCategory::label).sorted().toList();
    private static final String FORM_SCHEMA = formSchema();
    private boolean initialised;
    private ComponentDataProvider classifier;

    @Override public String id() { return ID; }
    @Override public String name() { return "Unexpected dependency functionalities"; }
    @Override public String about() {
        return "Select functionalities that would be unexpected in this application's dependencies. "
                + "Reports matching direct and transitive dependencies with static callsite evidence and a dependency path. "
                + "Matches need review; they do not prove runtime execution. Unassessed packages are reported separately.";
    }
    @Override public String getFormSchema() { return FORM_SCHEMA; }

    @Override public void init(Context context) { initialised = true; }

    @Override public void available() throws ServiceUnavailableException {
        // sbomble checks availability before it calls resolved(Registry).
        if (!initialised) throw new ServiceUnavailableException("This analysis has not been initialised");
    }

    @Override public Map<String, Predicate<Version>> getDependencies() {
        return Map.of(PROVIDER_ID, version -> version.major() == 1);
    }

    @Override public void resolved(Registry registry) {
        classifier = registry.componentData(PROVIDER_ID).orElse(null);
    }

    @Override public Result analyse(Sbom sbom, Map<String, Object> form) throws ServiceUnavailableException {
        return run(sbom, form).result();
    }

    @Override public String getAnalysisReport(Sbom sbom, Map<String, Object> form) throws ServiceUnavailableException {
        Run run = run(sbom, form);
        return CallsiteReport.render(run.result(), run.sections());
    }

    /** Request-local details supply both SPI findings and the report, without retaining the SBOM. */
    private record Run(Result result, List<CallsiteReport.Section> sections) {
        static Run empty(String summary) { return new Run(new Result(summary, List.of()), List.of()); }
    }

    private Run run(Sbom sbom, Map<String, Object> form) throws ServiceUnavailableException {
        available();
        Options options = options(form);
        Objects.requireNonNull(sbom, "sbom");
        if (options.categories().isEmpty()) {
            return Run.empty("No unexpected functionalities selected. Select one or more categories to check dependencies.");
        }
        if (classifier == null) throw new ServiceUnavailableException("The component classification provider has not been resolved");
        classifier.available();
        if (sbom.getRoot() == null) return Run.empty("The document names no root component; no dependencies were checked.");

        List<Finding> findings = new ArrayList<>();
        List<CallsiteReport.Section> sections = new ArrayList<>();
        int classified = 0;
        int unassessed = 0;
        int flagged = 0;
        int matches = 0;
        List<DependencyPath> dependencies = dependencies(sbom.getRoot(), options.includeTests());
        for (DependencyPath dependency : dependencies) {
            Map<String, Object> data;
            try {
                data = classifier.data(dependency.component().getId());
            } catch (ServiceUnavailableException | IllegalArgumentException exception) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new ServiceUnavailableException("Functionality analysis interrupted", exception);
                }
                findings.add(unassessed(dependency, exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage()));
                unassessed++;
                continue;
            }
            Object supplied = data.get(ComponentClassificationProvider.CATEGORIES);
            if (!(supplied instanceof Collection<?> labels) || labels.isEmpty()
                    || labels.contains(ComponentClassificationProvider.UNKNOWN)
                    || !labels.stream().allMatch(value -> value instanceof String && LABELS.contains(value))) {
                findings.add(unassessed(dependency, String.valueOf(data.getOrDefault(ComponentClassificationProvider.NOTE,
                        "No supported classification evidence was available; functionality remains unassessed"))));
                unassessed++;
                continue;
            }
            classified++;
            int before = matches;
            for (String category : options.categories()) {
                if (!((Collection<?>) supplied).contains(category)) continue;
                List<CallsiteReport.Evidence> evidence = evidence(data, category);
                Map<String, Object> values = new LinkedHashMap<>();
                values.put("functionality", category);
                values.put("evidenceCount", evidence.size());
                values.put("evidence", evidence.stream().map(CallsiteReport.Evidence::reason).collect(java.util.stream.Collectors.joining("\n\n")));
                if (data.get(ComponentClassificationProvider.PROVENANCE) instanceof Map<?, ?> provenance
                        && provenance.get("artifact") instanceof String artifact) values.put("artifact", artifact);
                var finding = new Finding(List.of(dependency.component().getId()), UNEXPECTED,
                        "Dependency has selected unexpected functionality: " + category, values, dependency.path(), Severity.WARN);
                findings.add(finding);
                sections.add(new CallsiteReport.Section(finding, evidence));
                matches++;
            }
            if (matches > before) flagged++;
        }
        return new Run(new Result("Examined " + dependencies.size() + " dependencies: " + classified + " classified, " + unassessed
                + " unassessed; " + flagged + " dependencies flagged (" + matches + " selected functionality matches). "
                + "Selected functionalities: " + String.join(", ", options.categories()) + ". "
                + "Static callsites indicate potential capabilities; findings require review, and unassessed packages are not cleared.", findings), List.copyOf(sections));
    }

    private static Finding unassessed(DependencyPath dependency, String reason) {
        return new Finding(List.of(dependency.component().getId()), UNASSESSED,
                "Dependency functionality could not be assessed", Map.of("reason", reason), dependency.path(), Severity.INFO);
    }

    private static List<CallsiteReport.Evidence> evidence(Map<String, Object> data, String category) {
        Map<String, CallsiteReport.Evidence> reasons = new LinkedHashMap<>();
        if (data.get(ComponentClassificationProvider.EVIDENCE) instanceof Collection<?> evidence) {
            for (Object value : evidence) {
                if (value instanceof Map<?, ?> entry && category.equals(entry.get("category"))
                        && entry.get("reason") instanceof String reason) {
                    Map<?, ?> callsite = entry.get("callsite") instanceof Map<?, ?> fields ? fields : Map.of();
                    reasons.putIfAbsent(reason, new CallsiteReport.Evidence(reason, callsite));
                }
            }
        }
        return List.copyOf(reasons.values());
    }

    private record DependencyPath(Component component, List<String> path) {}

    /** Breadth-first traversal retains a shortest path, tolerates cycles and follows duplicate occurrences. */
    private static List<DependencyPath> dependencies(Component root, boolean includeTests) {
        var pending = new ArrayDeque<DependencyPath>();
        pending.add(new DependencyPath(root, List.of(root.getId())));
        Set<Component> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        Map<String, DependencyPath> dependencies = new LinkedHashMap<>();
        while (!pending.isEmpty()) {
            DependencyPath current = pending.removeFirst();
            Component component = current.component();
            if (!visited.add(component)) continue;
            Component canonical = component.getCanonicalComponent();
            boolean isRoot = root.getId().equals(canonical.getId());
            if (!isRoot && !includeTests && canonical.isTest()) continue;
            if (!isRoot) dependencies.putIfAbsent(canonical.getId(), new DependencyPath(canonical, current.path()));
            var targets = new ArrayList<>(component.getDependencies());
            if (canonical != component) targets.addAll(canonical.getDependencies());
            for (Component target : targets) {
                var path = new ArrayList<>(current.path());
                path.add(target.getId());
                pending.addLast(new DependencyPath(target, List.copyOf(path)));
            }
        }
        return List.copyOf(dependencies.values());
    }

    private record Options(List<String> categories, boolean includeTests) {}

    private static Options options(Map<String, Object> form) {
        if (form == null) return new Options(List.of(), false);
        if (!Set.of(CATEGORIES, INCLUDE_TESTS).containsAll(form.keySet())) throw new IllegalArgumentException("Unknown analysis option");
        Object supplied = form.getOrDefault(CATEGORIES, List.of());
        if (!(supplied instanceof List<?> categories)
                || !categories.stream().allMatch(value -> value instanceof String && LABELS.contains(value))) {
            throw new IllegalArgumentException("categories must be a list of FunctionalityCategory labels");
        }
        if (new LinkedHashSet<>(categories).size() != categories.size()) throw new IllegalArgumentException("categories must be unique");
        Object includeTests = form.getOrDefault(INCLUDE_TESTS, false);
        if (!(includeTests instanceof Boolean)) throw new IllegalArgumentException("includeTests must be a boolean");
        return new Options(categories.stream().map(String.class::cast).sorted().toList(), (Boolean) includeTests);
    }

    private static String formSchema() {
        var schema = new ObjectMapper().createObjectNode();
        schema.put("$schema", "https://json-schema.org/draft/2020-12/schema");
        schema.put("title", "Unexpected dependency functionalities");
        schema.put("type", "object");
        schema.put("additionalProperties", false);
        var properties = schema.putObject("properties");
        var categories = properties.putObject(CATEGORIES);
        categories.put("type", "array");
        categories.put("title", "Unexpected functionalities");
        categories.put("description", "Select one or more functionalities to flag when found in dependencies.");
        categories.put("uniqueItems", true);
        categories.put("maxItems", LABELS.size());
        categories.putArray("default");
        var items = categories.putObject("items");
        items.put("type", "string");
        var labels = items.putArray("enum");
        LABELS.forEach(labels::add);
        var tests = properties.putObject(INCLUDE_TESTS);
        tests.put("type", "boolean");
        tests.put("title", "Include test and build dependencies");
        tests.put("default", false);
        return schema.toString();
    }
}
