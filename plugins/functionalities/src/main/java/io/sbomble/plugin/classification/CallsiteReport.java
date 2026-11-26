/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import io.sbomble.spi.Finding;
import io.sbomble.spi.Reports;
import io.sbomble.spi.Result;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Server-side report layout; the client only needs its existing generic Markdown table renderer. */
final class CallsiteReport {
    record Evidence(String reason, Map<?, ?> callsite) {
        Evidence { callsite = Map.copyOf(callsite); }
        boolean structured() {
            return callsite.get("api") instanceof String && callsite.get("caller") instanceof String
                    && callsite.get("entry") instanceof String;
        }
    }
    record Section(Finding finding, List<Evidence> evidence) {
        Section { evidence = List.copyOf(evidence); }
    }

    private CallsiteReport() {}

    static String render(Result result, List<Section> sections) {
        var markdown = new StringBuilder("# Unexpected dependency functionalities\n\n");
        if (result.summary() != null) markdown.append(text(result.summary())).append("\n\n");
        String previous = null;
        Set<String> limitations = new LinkedHashSet<>();
        for (Section section : sections) {
            Finding finding = section.finding();
            String component = finding.nodes().get(0);
            if (!component.equals(previous)) {
                markdown.append("## ").append(code(component)).append("\n\n");
                if (!finding.context().isEmpty()) markdown.append("Dependency path: ")
                        .append(finding.context().stream().map(CallsiteReport::code).collect(Collectors.joining(" → "))).append("\n\n");
                if (finding.values().get("artifact") instanceof String artifact) {
                    markdown.append("Artifact: ").append(code(artifact)).append("\n\n");
                }
                previous = component;
            }
            markdown.append("### ").append(text(finding.values().get("functionality"))).append("\n\n")
                    .append("WARN — ").append(section.evidence().size()).append(" supporting callsites.\n\n");
            renderEvidence(markdown, section.evidence());
            for (Evidence evidence : section.evidence()) {
                if (evidence.callsite().get("limitations") instanceof String value && !value.isBlank()) limitations.add(value);
            }
        }
        List<Finding> unassessed = result.findings().stream()
                .filter(finding -> finding.kind().equals(UnexpectedFunctionalityAnalysis.UNASSESSED)).toList();
        if (!unassessed.isEmpty()) markdown.append(Reports.markdown(new Result(null, unassessed))).append('\n');
        if (!limitations.isEmpty()) {
            markdown.append("## Analysis limits\n\n");
            for (String limitation : limitations) markdown.append(text(limitation)).append("\n\n");
        }
        return markdown.toString();
    }

    private static void renderEvidence(StringBuilder markdown, List<Evidence> evidence) {
        var structured = evidence.stream().filter(Evidence::structured).toList();
        if (!structured.isEmpty()) {
            Map<String, Integer> explanations = new LinkedHashMap<>();
            for (Evidence entry : structured) {
                String detail = string(entry.callsite(), "detail");
                if (!detail.isBlank()) explanations.computeIfAbsent(detail, ignored -> explanations.size() + 1);
            }
            boolean numbered = explanations.size() > 1;
            boolean source = structured.stream().anyMatch(entry -> entry.callsite().containsKey("sourceCallee"));
            markdown.append("| API | Caller | Package entry | Location |");
            if (source) markdown.append(" Source callee |");
            if (numbered) markdown.append(" Explanation |");
            markdown.append("\n| --- | --- | --- | --- |");
            if (source) markdown.append(" --- |");
            if (numbered) markdown.append(" --- |");
            markdown.append('\n');
            for (Evidence entry : structured) {
                Map<?, ?> fields = entry.callsite();
                String api = symbol(fields, "api", "apiDescriptor");
                String kind = string(fields, "kind");
                if (!kind.isBlank() && !kind.equals("callsite")) api += " (" + text(kind) + ")";
                markdown.append("| ").append(api).append(" | ").append(symbol(fields, "caller", "callerDescriptor"))
                        .append(" | ").append(code(string(fields, "entry"))).append(" | ").append(location(fields)).append(" |");
                if (source) markdown.append(' ').append(code(string(fields, "sourceCallee"))).append(" |");
                if (numbered) markdown.append(' ').append(explanations.getOrDefault(string(fields, "detail"), 0) == 0
                        ? "—" : explanations.get(string(fields, "detail"))).append(" |");
                markdown.append('\n');
            }
            markdown.append('\n');
            for (var explanation : explanations.entrySet()) {
                markdown.append(numbered ? "Explanation " + explanation.getValue() + ": " : "Evidence: ")
                        .append(text(explanation.getKey())).append("\n\n");
            }
        }
        // Older provider responses remain useful; their prose is never parsed to invent callsite fields.
        List<Evidence> legacy = evidence.stream().filter(entry -> !entry.structured()).toList();
        if (!legacy.isEmpty()) {
            markdown.append("| # | Callsite evidence |\n| --- | --- |\n");
            for (int i = 0; i < legacy.size(); i++) markdown.append("| ").append(i + 1).append(" | ")
                    .append(text(legacy.get(i).reason())).append(" |\n");
            markdown.append('\n');
        }
        if (evidence.isEmpty()) markdown.append("The classifier supplied no callsite evidence for this finding.\n\n");
    }

    private static String location(Map<?, ?> fields) {
        List<String> location = new ArrayList<>();
        if (fields.get("line") instanceof Number line) {
            String source = "line " + line;
            if (fields.get("column") instanceof Number column) source += ":" + column;
            location.add(source);
        } else location.add("source line unavailable");
        if (fields.get("instruction") instanceof Number instruction) location.add("instruction " + instruction);
        return String.join("; ", location);
    }

    private static String symbol(Map<?, ?> fields, String name, String descriptor) {
        String symbol = code(string(fields, name));
        String signature = string(fields, descriptor);
        return signature.isEmpty() ? symbol : symbol + " " + code(signature);
    }

    private static String string(Map<?, ?> fields, String key) {
        return fields.get(key) instanceof String value ? value : "";
    }

    /** A field cannot add a Markdown row, block or column. HTML remains text in the generic client. */
    private static String text(Object value) {
        return String.valueOf(value).replaceAll("(?U)\\s+", " ").strip().replace("|", "\\|");
    }

    private static String code(String value) {
        if (value.isEmpty()) return "—";
        String clean = text(value);
        String delimiter = "`";
        while (clean.contains(delimiter)) delimiter += "`";
        String padding = clean.startsWith("`") || clean.endsWith("`") ? " " : "";
        return delimiter + padding + clean + padding + delimiter;
    }
}
