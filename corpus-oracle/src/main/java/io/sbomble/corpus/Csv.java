package io.sbomble.corpus;

import java.util.ArrayList;
import java.util.List;

/**
 * The tabular output of a report.
 *
 * <p>Every field is quoted, whether or not it holds a separator: the fields are document names,
 * license values and references read from the corpus, and what a reader of the file sees should not
 * depend on which of them happened to hold a comma.</p>
 */
public final class Csv {

    private Csv() {
    }

    /** The rows under these columns, a row to a line, the columns first. */
    public static String of(List<String> columns, List<List<String>> rows) {
        StringBuilder text = new StringBuilder(line(columns));
        for (List<String> row : rows) {
            text.append(line(row));
        }
        return text.toString();
    }

    /** One line: every field quoted, a quote within a field written as two. */
    public static String line(List<String> fields) {
        List<String> quoted = new ArrayList<>();
        for (String field : fields) {
            quoted.add('"' + field.replace("\"", "\"\"") + '"');
        }
        return String.join(",", quoted) + "\n";
    }
}
