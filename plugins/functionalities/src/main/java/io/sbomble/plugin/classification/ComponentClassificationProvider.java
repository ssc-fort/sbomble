/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Context;
import io.sbomble.spi.ServiceUnavailableException;
import org.sscfort.functmapping.classifier.FunctionalityAnalyser;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Adapts static package callsite analysis to sbomble's purl-based component provider SPI. */
public class ComponentClassificationProvider implements ComponentDataProvider {
    public static final String CATEGORIES = "categories";
    public static final String UNKNOWN = "unknown";
    public static final String MATCHED = "matched";
    public static final String NOTE = "note";
    public static final String PROVENANCE = "provenance";
    public static final String EVIDENCE = "evidence";
    private FunctionalityAnalyser analyser;
    private ArtifactResolver resolver;
    private int targetJavaVersion;

    @Override
    public void init(Context context) throws ServiceUnavailableException {
        try {
            int target = Integer.parseInt(context.setting("targetJavaVersion")
                    .orElse(Integer.toString(Runtime.version().feature())));
            if (target < 8) throw new IllegalArgumentException("targetJavaVersion must be at least 8");
            var nextAnalyser = new FunctionalityAnalyser(target);
            var nextResolver = new ArtifactResolver(context);
            targetJavaVersion = target;
            analyser = nextAnalyser;
            resolver = nextResolver;
        } catch (IOException | RuntimeException | LinkageError exception) {
            throw new ServiceUnavailableException("Cannot initialise functionality classifier: " + exception.getMessage(), exception);
        }
    }

    /** Exact taxonomy labels, or unknown when no supported evidence is available. */
    @SuppressWarnings("unchecked")
    public Set<String> classify(String componentId) throws ServiceUnavailableException {
        return (Set<String>) data(componentId).get(CATEGORIES);
    }

    @Override
    public Map<String, Object> data(String componentId) throws ServiceUnavailableException {
        available();
        if (componentId == null || componentId.isBlank()) throw new IllegalArgumentException("The component id must not be empty");
        Purl purl = Purl.parse(componentId);
        if (purl == null) return unknown("The component is not identified by a valid package url");
        if (!Set.of("maven", "npm", "pypi").contains(purl.type())) {
            return unknown("Unsupported package ecosystem: " + purl.type());
        }
        if (purl.version() == null || purl.version().isBlank()) {
            return unknown("An exact package version is required for static analysis");
        }
        try {
            return resolver.withArtifact(purl, artifact -> analyse(purl, artifact));
        } catch (IllegalArgumentException exception) {
            return unknown(exception.getMessage());
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ServiceUnavailableException("Package resolution interrupted: " + purl.canonical(), exception);
        } catch (IOException exception) {
            throw new ServiceUnavailableException("Cannot resolve " + purl.canonical() + ": " + exception.getMessage(), exception);
        }
    }

    private Map<String, Object> analyse(Purl purl, ArtifactResolver.Artifact artifact) throws ServiceUnavailableException {
        Set<FunctionalityMapping> mappings;
        try {
            mappings = analyser.analyse(artifact.file().toFile());
        } catch (UncheckedIOException | IllegalArgumentException | IllegalStateException | LinkageError exception) {
            throw new ServiceUnavailableException("Cannot analyse " + purl.canonical() + ": " + exception.getMessage(), exception);
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        Set<String> labels = mappings.stream().map(mapping -> mapping.category().label())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        answer.put(CATEGORIES, labels.isEmpty() ? Set.of(UNKNOWN) : Collections.unmodifiableSet(labels));
        answer.put(MATCHED, purl.canonical());
        answer.put(EVIDENCE, mappings.stream().map(ComponentClassificationProvider::evidence).toList());
        if (labels.isEmpty()) answer.put(NOTE, "No supported standard-library callsite patterns found; other functionality remains unassessed");
        answer.put(PROVENANCE, Map.of("classifier", "functionality-mapping-classifier",
                "method", "static standard-library callsite analysis", "artifact", artifact.source(),
                "targetJavaVersion", targetJavaVersion, "hostJavaVersion", Runtime.version().feature()));
        return Collections.unmodifiableMap(answer);
    }

    private static Map<String, Object> evidence(FunctionalityMapping mapping) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("category", mapping.category().label());
        evidence.put("reason", mapping.reason());
        var callsite = mapping.callsite();
        if (callsite != null) {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("language", callsite.language());
            fields.put("api", callsite.api());
            fields.put("caller", callsite.caller());
            fields.put("entry", callsite.entry());
            fields.put("kind", callsite.kind());
            fields.put("detail", callsite.detail());
            if (callsite.line() != null) fields.put("line", callsite.line());
            if (callsite.column() != null) fields.put("column", callsite.column());
            if (callsite.instruction() != null) fields.put("instruction", callsite.instruction());
            if (callsite.apiDescriptor() != null) fields.put("apiDescriptor", callsite.apiDescriptor());
            if (callsite.callerDescriptor() != null) fields.put("callerDescriptor", callsite.callerDescriptor());
            if (callsite.sourceCallee() != null) fields.put("sourceCallee", callsite.sourceCallee());
            if (callsite.limitations() != null) fields.put("limitations", callsite.limitations());
            evidence.put("callsite", Collections.unmodifiableMap(fields));
        }
        return Collections.unmodifiableMap(evidence);
    }

    private Map<String, Object> unknown(String note) {
        return Map.of(CATEGORIES, Set.of(UNKNOWN), EVIDENCE, java.util.List.of(), NOTE, note);
    }

    @Override
    public void available() throws ServiceUnavailableException {
        if (analyser == null || resolver == null) throw new ServiceUnavailableException("This service has not been initialised");
    }

    @Override public String id() { return ComponentClassificationProvider.class.getName(); }
    @Override public String name() { return "Component classification"; }
    @Override public final String about() {
        return "Functional categories supported by static callsite evidence in versioned Java, Python and JavaScript packages. "
                + "Uses functionality-mapping-classifier; package code is never executed. Findings describe potential "
                + "capabilities, not runtime reachability. An unknown result does not establish absence of functionality.";
    }
}
