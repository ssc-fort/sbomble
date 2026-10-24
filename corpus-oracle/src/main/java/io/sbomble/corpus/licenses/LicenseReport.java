package io.sbomble.corpus.licenses;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Document;
import io.sbomble.corpus.SBOMReaders;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** What the corpus writes in a license field, and what sbomble reads it as. */
public final class LicenseReport {

    /** A line of what the run found: the file, how many values it holds, how often they are written. */
    private static final String SUMMARY = "%-56s %7s %13s%n";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private LicenseReport() {
    }

    /**
     * How often the corpus writes each license value. Only the documents sbomble accepts are read:
     * where it rejects one there is no reading to report on, and the acceptance pass covers that.
     */
    public static Map<LicenseValue, Written> counts(List<Document> documents) {
        Map<LicenseValue, long[]> occurrences = new LinkedHashMap<>();
        Map<LicenseValue, Map<String, Long>> tools = new LinkedHashMap<>();
        for (Document document : documents) {
            for (LicenseValue value : values(document)) {
                occurrences.computeIfAbsent(value, key -> new long[1])[0]++;
                tools.computeIfAbsent(value, key -> new LinkedHashMap<>())
                        .merge(document.tool(), 1L, Long::sum);
            }
        }
        Map<LicenseValue, Written> counts = new LinkedHashMap<>();
        occurrences.forEach((value, counted) ->
                counts.put(value, new Written(counted[0], tools.get(value))));
        return counts;
    }

    /** One row per value, the values the corpus writes most first. */
    public static List<Row> rows(Map<LicenseValue, Written> counts) {
        List<Row> rows = new ArrayList<>();
        for (Map.Entry<LicenseValue, Written> counted : counts.entrySet()) {
            LicenseValue value = counted.getKey();
            rows.add(new Row(value, counted.getValue(), LicenseOracle.bucket(value),
                    LicenseOracle.read(value)));
        }
        rows.sort(Comparator.comparingLong(Row::occurrences).reversed());
        return rows;
    }

    /** The tools of a value, most written first, as one field. */
    public static String tools(Map<String, Long> tools) {
        return tools.entrySet().stream()
                .sorted(Comparator.comparingLong((Map.Entry<String, Long> tool) -> tool.getValue())
                        .reversed())
                .map(tool -> tool.getKey() + " " + tool.getValue())
                .collect(java.util.stream.Collectors.joining(", "));
    }

    /**
     * The rows of each file of the report, by the name the file is given. A file is one field and one
     * bucket, because what is to be done about a value depends on both: a name the list does not hold
     * is a license to teach the dictionary, where an expression it does not hold is a defect of the
     * document.
     *
     * <p>Every file a field can have is written, empty where the corpus holds nothing for it: that a
     * field has nothing wrong with it is a finding, and a file left out says nothing, because a reader
     * cannot tell it from one the report never writes. Every value is in one of them, so the files are
     * what the corpus holds rather than a selection from it.</p>
     */
    public static Map<String, List<Row>> files(List<Row> rows) {
        Map<String, List<Row>> files = new LinkedHashMap<>();
        for (Field field : Field.values()) {
            for (Bucket bucket : Bucket.values()) {
                if (field.expression() || bucket != Bucket.REPAIRED_INVALID_EXPRESSION) {
                    files.put(fileName(field, bucket), new ArrayList<>());
                }
            }
        }
        for (Row row : rows) {
            files.get(fileName(row.value().field(), row.bucket())).add(row);
        }
        return files;
    }

    /**
     * The licenses the corpus names and how often, with the spellings of one license next to each
     * other: two spellings are two nodes of the model, and adjacency is what shows it.
     */
    public static String licenses(List<Row> rows) {
        Map<String, Long> counts = new LinkedHashMap<>();
        Map<String, Map<String, Long>> tools = new LinkedHashMap<>();
        for (Row row : rows) {
            for (String license : row.licenses()) {
                counts.merge(license, row.occurrences(), Long::sum);
                Map<String, Long> wrote = tools.computeIfAbsent(license, key -> new LinkedHashMap<>());
                row.written().tools().forEach((tool, times) -> wrote.merge(tool, times, Long::sum));
            }
        }
        StringBuilder text = new StringBuilder();
        counts.keySet().stream().sorted(Comparator.comparing(LicenseReport::together))
                .forEach(license -> text.append(counts.get(license)).append('\t')
                        .append(license).append('\t')
                        .append(tools(tools.get(license))).append('\n'));
        return text.toString();
    }

    /**
     * What the spellings of one license have in common, for ordering only -- identity stays
     * {@code LicenseDictionary.shortName}'s to decide, and this folds more than it does.
     */
    private static String together(String license) {
        return license.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9+]+", " ")
                .replaceAll("\\b(the|licence|license|licenses|version|v)\\b", " ")
                .trim().replaceAll("\\s+", " ");
    }

    /** How often the corpus writes these values. */
    public static long occurrences(List<Row> rows) {
        long occurrences = 0;
        for (Row row : rows) {
            occurrences += row.occurrences();
        }
        return occurrences;
    }

    /** The file the values of one field in one bucket are written as. */
    public static String fileName(Field field, Bucket bucket) {
        return field.label().replaceAll("[^A-Za-z0-9]+", "-").toLowerCase()
                + "--" + bucket.label() + ".txt";
    }

    /** A file of the report: the value, what it is read as, and what wrote it. */
    public static String lines(List<Row> rows) {
        StringBuilder text = new StringBuilder();
        for (Row row : rows) {
            text.append(row.occurrences()).append('\t')
                    .append(oneLine(row.value().text())).append('\t')
                    .append(String.join(" | ", row.licenses())).append('\t')
                    .append(tools(row.written().tools())).append('\n');
        }
        return text.toString();
    }

    /** A value as one line, i.e. a license text a tool wrote into the field does not break the file. */
    private static String oneLine(String value) {
        return value.replaceAll("\\s+", " ").trim();
    }

    /** The license values of a document, empty where sbomble does not read it. */
    private static List<LicenseValue> values(Document document) {
        if (!SBOMReaders.sbomble(document).accepted()) {
            return List.of();
        }
        JsonNode root = json(document);
        if (root == null || !root.isObject()) {
            return List.of();
        }
        return switch (document.standard()) {
            case CYCLONE_DX -> LicenseValues.cycloneDx(root);
            case SPDX -> LicenseValues.spdx(root);
        };
    }

    /** The document as JSON, or null if it is not JSON. */
    private static JsonNode json(Document document) {
        try {
            return MAPPER.readTree(document.path().toFile());
        } catch (Throwable cause) {
            return null;
        }
    }

    /**
     * Reads the corpus and writes the report. From the repository root:
     *
     * <pre>mvn -Pcorpus -pl corpus-oracle -am test-compile \
     *   dependency:build-classpath -Dmdep.outputFile=target/cp.txt
     * java -cp "corpus-oracle/target/classes:server/target/classes:spi/target/classes:\
     *   $(cat corpus-oracle/target/cp.txt)" \
     *   io.sbomble.corpus.licenses.LicenseReport corpus-oracle/corpus target/licenses</pre>
     *
     * <p>The parser comes from the reactor's class directories rather than from the installed
     * {@code sbomble-server} jar, which is repackaged and holds its classes under {@code BOOT-INF}
     * where a classpath cannot see them. That is also why this is not run with {@code exec:java},
     * which the command line runs in every module of the reactor, the parent first.</p>
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("usage: LicenseReport <corpus> [report directory]");
            System.exit(2);
        }
        Path directory = Path.of(args.length > 1 ? args[1] : "license-report");

        List<Row> rows = rows(counts(Corpus.documents(Path.of(args[0]))));
        Map<String, List<Row>> files = files(rows);

        Files.createDirectories(directory);
        Files.writeString(directory.resolve("licenses.txt"), licenses(rows));
        for (Map.Entry<String, List<Row>> file : files.entrySet()) {
            Files.writeString(directory.resolve(file.getKey()), lines(file.getValue()));
        }

        print(files, rows, directory);
    }

    /** What the run found. */
    private static void print(Map<String, List<Row>> files, List<Row> rows, Path directory) {
        System.out.printf(SUMMARY, "file", "values", "occurrences");
        files.forEach((name, written) -> System.out.printf(SUMMARY, name,
                Integer.toString(written.size()), Long.toString(occurrences(written))));
        System.out.printf("%n%d license values, %d of them distinct%n", occurrences(rows), rows.size());
        System.out.println(directory);
    }
}
