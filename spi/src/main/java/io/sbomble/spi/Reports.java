/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Renders a {@link Result} as markdown: the summary, then a table per kind of finding.
 *
 * @author jens dietrich
 */
public final class Reports {

    /**
     * A column of a table.
     *
     * @param heading what the column is called
     * @param key the key of {@link Finding#values()} it reads, or null for one of the fixed columns
     */
    private record Column(String heading, String key) {
    }

    private static final String SEVERITY = "severity";
    private static final String NODES = "nodes";
    private static final String DESCRIPTION = "description";
    private static final String CONTEXT = "context";

    private Reports() {
    }

    /** A result as the summary and a table per kind. */
    public static String markdown(Result result) {
        StringBuilder markdown = new StringBuilder();
        if (result.summary() != null) {
            markdown.append(result.summary()).append('\n');
        }
        for (Map.Entry<String,List<Finding>> kind : byKind(result.findings()).entrySet()) {
            if (markdown.length() > 0) {
                markdown.append('\n');
            }
            markdown.append("## ").append(heading(kind.getKey())).append("\n\n")
                    .append(table(kind.getValue()));
        }
        return markdown.toString();
    }

    /** The findings by kind, kinds in the order they first appear. */
    private static Map<String,List<Finding>> byKind(List<Finding> findings) {
        Map<String,List<Finding>> byKind = new LinkedHashMap<>();
        for (Finding finding : findings) {
            byKind.computeIfAbsent(finding.kind(), kind -> new ArrayList<>()).add(finding);
        }
        return byKind;
    }

    /** Findings of one kind as a table, a row each. */
    private static String table(List<Finding> findings) {
        List<Column> columns = columns(findings);
        StringBuilder table = new StringBuilder();
        for (Column column : columns) {
            table.append("| ").append(cell(column.heading())).append(' ');
        }
        table.append("|\n");
        table.append("| --- ".repeat(columns.size())).append("|\n");
        for (Finding finding : findings) {
            table.append(row(finding, columns));
        }
        return table.toString();
    }

    /**
     * The columns of a table of these findings: the fixed ones they fill, then the keys they measured in
     * the order they first use them, then context. A description is always a column.
     */
    private static List<Column> columns(List<Finding> findings) {
        boolean severity = false;
        boolean nodes = false;
        boolean context = false;
        Set<String> keys = new LinkedHashSet<>();
        for (Finding finding : findings) {
            severity |= finding.severity() != null;
            nodes |= !finding.nodes().isEmpty();
            context |= !finding.context().isEmpty();
            keys.addAll(finding.values().keySet());
        }
        List<Column> columns = new ArrayList<>();
        if (severity) {
            columns.add(new Column(SEVERITY, null));
        }
        if (nodes) {
            columns.add(new Column(NODES, null));
        }
        columns.add(new Column(DESCRIPTION, null));
        for (String key : keys) {
            columns.add(new Column(heading(key), key));
        }
        if (context) {
            columns.add(new Column(CONTEXT, null));
        }
        return columns;
    }

    /**
     * The heading of a table for a kind, or of a column for a key: written as lowercase words. A
     * capital that follows a lowercase letter or a digit starts a word, and so does the last capital of
     * a run that is followed by a lowercase letter. An underscore or a hyphen is a space. So
     * <code>spdxListed</code>, <code>SPDXListed</code> and <code>spdx_listed</code> are all headed
     * "spdx listed". A key that has no letters or digits is headed as it is.
     */
    static String heading(String key) {
        String words = key.replaceAll("([\\p{Ll}\\p{Nd}])(\\p{Lu})", "$1 $2")
                .replaceAll("(\\p{Lu}+)(\\p{Lu}\\p{Ll})", "$1 $2")
                .replaceAll("[_\\-\\s]+", " ")
                .strip()
                .toLowerCase(Locale.ROOT);
        return words.isEmpty() ? key : words;
    }

    /** One finding as a row, a cell per column. */
    private static String row(Finding finding, List<Column> columns) {
        StringBuilder row = new StringBuilder();
        for (Column column : columns) {
            row.append("| ").append(cellOf(finding, column)).append(' ');
        }
        return row.append("|\n").toString();
    }

    /** What a finding writes in one column. */
    private static String cellOf(Finding finding, Column column) {
        if (column.key() != null) {
            return cell(finding.values().get(column.key()));
        }
        return switch (column.heading()) {
            case SEVERITY -> finding.severity() == null ? ""
                    : quoted(List.of(finding.severity().name()));
            case NODES -> quoted(finding.nodes());
            case DESCRIPTION -> cell(finding.description());
            default -> quoted(finding.context());
        };
    }

    /** A value as a cell: as it came, with a pipe escaped and whitespace collapsed. */
    private static String cell(Object value) {
        if (value == null) {
            return "";
        }
        // (?U) so that a line separator a json document can carry -- NEL, U+2028 -- is one of them
        return String.valueOf(value).replaceAll("(?U)\\s+", " ").strip().replace("|", "\\|");
    }

    /** Strings of one cell, each in backticks, joined with a comma. */
    private static String quoted(List<String> values) {
        StringBuilder cell = new StringBuilder();
        for (String value : values) {
            if (cell.length() > 0) {
                cell.append(", ");
            }
            cell.append('`').append(cell(value)).append('`');
        }
        return cell.toString();
    }
}
