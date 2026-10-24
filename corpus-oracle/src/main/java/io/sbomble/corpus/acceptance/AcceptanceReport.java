package io.sbomble.corpus.acceptance;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Csv;
import io.sbomble.corpus.Document;
import io.sbomble.corpus.Rejected;
import io.sbomble.corpus.SBOMReaders;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Where sbomble accepts a document that the reference implementation of its standard rejects.
 *
 * <p>Two outputs: one CSV of every such document and what the reference implementation said about
 * it, and one file per failure, named for it, holding the documents that failed that way.</p>
 *
 * <p>A row is a {@code Map<String, String>} of properties, one per column of {@link #COLUMNS}. A
 * map rather than a record because a row is only ever written out or grouped, never computed
 * with.</p>
 */
public final class AcceptanceReport {

    /** The columns of the CSV, in the order they are written. */
    public static final List<String> COLUMNS =
            List.of("document", "standard", "tool", "repository", "failure", "reason");

    /** Longest name a file of the report is given, short of the 255 bytes file systems allow. */
    private static final int NAME_LIMIT = 120;

    private AcceptanceReport() {
    }

    /** One row per document sbomble accepted and the reference implementation rejected. */
    public static List<Map<String, String>> rows(List<Document> documents) {
        List<Map<String, String>> rows = new ArrayList<>();
        for (Document document : documents) {
            if (SBOMReaders.oracle(document) instanceof Rejected rejected
                    && SBOMReaders.sbomble(document).accepted()) {
                rows.add(row(document, rejected));
            }
        }
        return rows;
    }

    /** The row a document and the reference implementation's rejection of it make. */
    public static Map<String, String> row(Document document, Rejected oracle) {
        return Map.of(
                "document", document.path().toString(),
                "standard", document.standard().token(),
                "tool", document.tool(),
                "repository", document.repository(),
                "failure", failure(oracle),
                "reason", oracle.reason());
    }

    /**
     * A rejection as the report groups it: what went wrong, and the part of what the reader said
     * that is the same for every document it says it about.
     */
    public static String failure(Rejected rejected) {
        String fixed = fixed(rejected.message());
        return fixed.isEmpty() ? rejected.failure() : rejected.failure() + ": " + fixed;
    }

    /** What a message says before it names the element of the document it is about. */
    private static String fixed(String message) {
        StringBuilder fixed = new StringBuilder();
        for (String word : message.split(" ")) {
            if (variable(word)) {
                break;
            }
            if (fixed.length() > 0) {
                fixed.append(' ');
            }
            fixed.append(word);
        }
        return fixed.toString();
    }

    /** Whether a word of a message names an element of a document rather than the failure. */
    private static boolean variable(String word) {
        if (word.startsWith("SPDXRef-") || word.startsWith("LicenseRef-") || word.startsWith("http")) {
            return true;
        }
        for (int i = 0; i < word.length(); i++) {
            if (Character.isDigit(word.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /**
     * A failure as a file name: the letters and digits of it, everything else a hyphen. A reason is
     * as long as the reader made it, so the name is cut to a length every file system takes.
     */
    public static String fileName(String failure) {
        String hyphenated = failure.replaceAll("[^A-Za-z0-9]+", "-");
        if (hyphenated.length() > NAME_LIMIT) {
            hyphenated = hyphenated.substring(0, NAME_LIMIT);
        }
        return hyphenated.replaceAll("^-+|-+$", "") + ".txt";
    }

    /** The rows that carry each value of a property, in the order they were read. */
    public static Map<String, List<Map<String, String>>> by(
            List<Map<String, String>> rows, String property) {
        Map<String, List<Map<String, String>>> groups = new LinkedHashMap<>();
        for (Map<String, String> row : rows) {
            groups.computeIfAbsent(row.getOrDefault(property, ""), value -> new ArrayList<>()).add(row);
        }
        return groups;
    }

    /** The value of one property of every row, one per line. */
    public static String lines(List<Map<String, String>> rows, String property) {
        StringBuilder text = new StringBuilder();
        for (Map<String, String> row : rows) {
            text.append(row.getOrDefault(property, "")).append('\n');
        }
        return text.toString();
    }

    /** The rows as CSV, headed by {@link #COLUMNS}. */
    public static String csv(List<Map<String, String>> rows) {
        List<List<String>> fields = new ArrayList<>();
        for (Map<String, String> row : rows) {
            List<String> values = new ArrayList<>();
            for (String column : COLUMNS) {
                values.add(row.getOrDefault(column, ""));
            }
            fields.add(values);
        }
        return Csv.of(COLUMNS, fields);
    }

    /**
     * Reads the corpus with both readers and writes the report. From the repository root:
     *
     * <pre>mvn -Pcorpus -pl corpus-oracle -am test-compile \
     *   dependency:build-classpath -Dmdep.outputFile=target/cp.txt
     * java -cp "corpus-oracle/target/classes:server/target/classes:spi/target/classes:\
     *   $(cat corpus-oracle/target/cp.txt)" \
     *   io.sbomble.corpus.acceptance.AcceptanceReport corpus-oracle/corpus target/acceptance</pre>
     *
     * <p>The parser comes from the reactor's class directories rather than from the installed
     * {@code sbomble-server} jar, which is repackaged and holds its classes under {@code BOOT-INF}
     * where a classpath cannot see them. That is also why this is not run with {@code exec:java},
     * which the command line runs in every module of the reactor, the parent first.</p>
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("usage: AcceptanceReport <corpus> [report directory]");
            System.exit(2);
        }
        Path root = Path.of(args[0]);
        Path directory = Path.of(args.length > 1 ? args[1] : "acceptance-report");

        List<Document> documents = Corpus.documents(root);
        List<Map<String, String>> rows = rows(documents);

        Files.createDirectories(directory);
        Files.writeString(directory.resolve("acceptance-report.csv"), csv(rows));
        for (Map.Entry<String, List<Map<String, String>>> failure : by(rows, "failure").entrySet()) {
            Files.writeString(directory.resolve(fileName(failure.getKey())),
                    lines(failure.getValue(), "document"));
            System.out.printf("%7d  %s%n", failure.getValue().size(), failure.getKey());
        }
        System.out.printf("%d of %d documents: sbomble accepts, the reference implementation rejects%n",
                rows.size(), documents.size());
        System.out.println(directory);
    }
}
