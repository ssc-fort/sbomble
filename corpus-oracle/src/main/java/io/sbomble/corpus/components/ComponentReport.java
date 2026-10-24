package io.sbomble.corpus.components;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Csv;
import io.sbomble.corpus.Document;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Where the two readers of a document do not read the same components.
 *
 * <p>Three outputs: {@code component-report.csv}, the documents the two disagree about and by how
 * much; {@code missed.txt}, the components only the reference implementation read; and
 * {@code extra.txt}, the components only sbomble read.</p>
 *
 * <p>Only the documents the reference implementation read are compared.</p>
 */
public final class ComponentReport {

    /** The columns of the CSV, in the order they are written. */
    public static final List<String> COLUMNS =
            List.of("document", "standard", "tool", "repository", "oracle", "sbomble", "missed",
                    "extra");

    private ComponentReport() {
    }

    /** What the two readers made of the components of a document. */
    public static Reading reading(Document document) {
        List<Set<String>> oracle = switch (document.standard()) {
            case CYCLONE_DX -> Inventory.cycloneDx(document);
            case SPDX -> Inventory.spdx(document);
        };
        return new Reading(document, oracle, Inventory.sbomble(document));
    }

    /** One reading per document the reference implementation read components of. */
    public static List<Reading> readings(List<Document> documents) {
        List<Reading> readings = new ArrayList<>();
        for (Document document : documents) {
            Reading reading = reading(document);
            if (!reading.oracle().isEmpty()) {
                readings.add(reading);
            }
        }
        return readings;
    }

    /** The readings the two readers disagree about. */
    public static List<Reading> disagreements(List<Reading> readings) {
        List<Reading> disagreements = new ArrayList<>();
        for (Reading reading : readings) {
            if (!reading.agrees()) {
                disagreements.add(reading);
            }
        }
        return disagreements;
    }

    /** The row a reading makes: what each reader read, and how many components only one of them did. */
    public static List<String> row(Reading reading) {
        Document document = reading.document();
        return List.of(document.path().toString(),
                document.standard().token(),
                document.tool(),
                document.repository(),
                Integer.toString(reading.oracle().size()),
                Integer.toString(reading.sbomble().size()),
                Integer.toString(reading.missed().size()),
                Integer.toString(reading.extra().size()));
    }

    /** The readings as CSV, headed by {@link #COLUMNS}. */
    public static String csv(List<Reading> readings) {
        List<List<String>> rows = new ArrayList<>();
        for (Reading reading : readings) {
            rows.add(row(reading));
        }
        return Csv.of(COLUMNS, rows);
    }

    /**
     * The components the reference implementation read and sbomble did not, a document and a component
     * to a line. A component is written as every id it could be identified by, because which of them
     * sbomble would have given it is not known -- it read none of them.
     */
    public static String missed(List<Reading> readings) {
        StringBuilder text = new StringBuilder();
        for (Reading reading : readings) {
            for (Set<String> component : reading.missed()) {
                line(text, reading, String.join(" | ", component));
            }
        }
        return text.toString();
    }

    /** The components sbomble read and the reference implementation did not, a component to a line. */
    public static String extra(List<Reading> readings) {
        StringBuilder text = new StringBuilder();
        for (Reading reading : readings) {
            for (String component : reading.extra()) {
                line(text, reading, component);
            }
        }
        return text.toString();
    }

    private static void line(StringBuilder text, Reading reading, String component) {
        text.append(reading.document().path()).append('\t').append(component).append('\n');
    }

    /**
     * Reads the corpus with both readers and writes the report. From the repository root:
     *
     * <pre>mvn -Pcorpus -pl corpus-oracle -am test-compile \
     *   dependency:build-classpath -Dmdep.outputFile=target/cp.txt
     * java -cp "corpus-oracle/target/classes:server/target/classes:spi/target/classes:\
     *   $(cat corpus-oracle/target/cp.txt)" \
     *   io.sbomble.corpus.components.ComponentReport corpus-oracle/corpus target/components</pre>
     *
     * <p>The parser comes from the reactor's own class directories rather than from the installed
     * {@code sbomble-server} jar, which is repackaged and holds its classes under {@code BOOT-INF}
     * where a classpath cannot see them. That is also why this is not run with {@code exec:java},
     * which the command line runs in every module of the reactor, the parent first.</p>
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("usage: ComponentReport <corpus> [report directory]");
            System.exit(2);
        }
        Path directory = Path.of(args.length > 1 ? args[1] : "component-report");

        List<Document> documents = Corpus.documents(Path.of(args[0]));
        List<Reading> readings = readings(documents);
        List<Reading> disagreements = disagreements(readings);

        Files.createDirectories(directory);
        Files.writeString(directory.resolve("component-report.csv"), csv(disagreements));
        Files.writeString(directory.resolve("missed.txt"), missed(disagreements));
        Files.writeString(directory.resolve("extra.txt"), extra(disagreements));

        print(documents, readings, disagreements, directory);
    }

    /** What the run found. */
    private static void print(List<Document> documents, List<Reading> readings,
            List<Reading> disagreements, Path directory) {
        int oracle = 0;
        int sbomble = 0;
        int missed = 0;
        int extra = 0;
        for (Reading reading : readings) {
            oracle += reading.oracle().size();
            sbomble += reading.sbomble().size();
            missed += reading.missed().size();
            extra += reading.extra().size();
        }
        System.out.printf("%d of %d documents compared; the reference implementation read no "
                + "components of the rest%n", readings.size(), documents.size());
        System.out.printf("%d of them the two readers disagree about%n", disagreements.size());
        System.out.printf("%d components read by the reference implementation, %d by sbomble%n",
                oracle, sbomble);
        System.out.printf("%d components sbomble did not read, %d it read alone%n", missed, extra);
        System.out.println(directory);
    }
}
