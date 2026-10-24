package io.sbomble.corpus.relationships;

import io.sbomble.corpus.Corpus;
import io.sbomble.corpus.Document;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Which relationships the corpus states, and what sbomble does with them.
 *
 * <p>One file per {@link Treatment}, holding the relationships it became of, and one summary of how
 * many there are of each, by the type of relationship and by the tool that wrote it. The files are for
 * looking at a relationship, the summary for counting them; nothing has to be counted by hand from the
 * files, because a number that ends up in a write-up should be one this report emits.</p>
 *
 * <p>Every file is written, empty where the corpus holds nothing for it: that nothing of a kind went
 * wrong is a finding, and a file left out says nothing. The exception is
 * {@link Treatment#UNREACHABLE_FILE}, which no one can read and which would be a gigabyte of lines;
 * the summary holds its count and says the file is not written.</p>
 *
 * <p>Only the documents the reference implementation read relationships of are compared: where it read
 * none there is nothing to compare against, and the acceptance pass reports the documents it could not
 * read at all.</p>
 */
public final class RelationshipReport {

    /** A line of a table of the summary: what is counted, how many documents, how many of it. */
    private static final String SUMMARY = "%-46s %9s %12s%n";

    private RelationshipReport() {
    }

    /** What the two readers made of the relationships of a document. */
    public static Reading reading(Document document) {
        List<Stated> stated = switch (document.standard()) {
            case CYCLONE_DX -> Statements.cycloneDx(document);
            case SPDX -> Statements.spdx(document);
        };
        return new Reading(document, stated, Edges.sbomble(document));
    }

    /** One reading per document the reference implementation read relationships of. */
    public static List<Reading> readings(List<Document> documents) {
        List<Reading> readings = new ArrayList<>();
        for (Document document : documents) {
            Reading reading = reading(document);
            if (!reading.stated().isEmpty()) {
                readings.add(reading);
            }
        }
        return readings;
    }

    /** What became of every relationship these readings state, each judged once. */
    public static List<Treated> treated(List<Reading> readings) {
        List<Treated> treated = new ArrayList<>();
        for (Reading reading : readings) {
            for (Stated relationship : reading.stated()) {
                treated.add(new Treated(reading.document(), relationship,
                        reading.treatment(relationship)));
            }
        }
        return treated;
    }

    /** How many of the relationships a document states were treated each way. */
    public static Map<Treatment,Integer> treatments(Reading reading) {
        Map<Treatment,Integer> treatments = new LinkedHashMap<>();
        for (Stated relationship : reading.stated()) {
            treatments.merge(reading.treatment(relationship), 1, Integer::sum);
        }
        return treatments;
    }

    /**
     * The relationships treated this way, a relationship to a line: the document, the type, and the
     * two ends as the document names them and as the ids they could be identified by.
     *
     * <p>The tool is not a field of its own. It is in the name of the document, which is the first
     * field, so a file groups by tool with the same reading as by anything else in a line.</p>
     */
    public static String lines(List<Treated> treated, Treatment treatment) {
        StringBuilder text = new StringBuilder();
        for (Treated one : treated) {
            if (one.treatment() == treatment) {
                text.append(line(one.document(), one.relationship()));
            }
        }
        return text.toString();
    }

    /** One relationship as a line. */
    private static String line(Document document, Stated relationship) {
        return String.join("\t", document.path().toString(), relationship.type(),
                relationship.from().reference(), ids(relationship.from()),
                relationship.to().reference(), ids(relationship.to())) + "\n";
    }

    /** The ids an end could be identified by, or what kind of end it is where it has none. */
    private static String ids(Endpoint end) {
        return end instanceof Endpoint.Component component
                ? String.join(" | ", component.ids())
                : end.getClass().getSimpleName().toLowerCase(java.util.Locale.ROOT);
    }

    /** The edges sbomble holds that no document states, an edge to a line. */
    public static String invented(List<Reading> readings) {
        StringBuilder text = new StringBuilder();
        for (Reading reading : readings) {
            for (Edge edge : reading.invented()) {
                text.append(reading.document().path()).append('\t').append(edge.from()).append('\t')
                        .append(edge.to()).append('\n');
            }
        }
        return text.toString();
    }

    /** The file the relationships of one treatment are written to. */
    public static String fileName(Treatment treatment) {
        return treatment.label() + ".txt";
    }

    /**
     * What the run found: how much was compared, what became of it, and the same counts by the type of
     * relationship and by the tool that wrote it.
     *
     * <p>A tool and a type the corpus states only one way is sbomble's rule for that kind applied to
     * every relationship of it. One it states several ways is the same rule meeting the same kind and
     * coming out differently, so something other than the kind decided it -- which is where sbomble is
     * not robust against the documents rather than not faithful to the standards. The table says which
     * by writing every treatment a kind was given.</p>
     */
    public static String summary(List<Document> documents, List<Reading> readings,
            List<Treated> treated) {
        Map<String,Usage> byTreatment = new LinkedHashMap<>();
        Map<String,Usage> byType = new LinkedHashMap<>();
        Map<String,Usage> byTool = new LinkedHashMap<>();
        Map<String,Integer> subjects = new LinkedHashMap<>();
        for (Treated one : treated) {
            Document document = one.document();
            String type = document.standard().token() + " ";
            String tool = document.standard().token() + " " + document.tool() + " ";
            count(byTreatment, one.treatment().label(), document, one.treatment());
            count(byType, type + one.relationship().type(), document, one.treatment());
            count(byTool, tool + one.relationship().type(), document, one.treatment());
            if (one.treatment() == Treatment.UNREACHABLE_SUBJECT) {
                subjects.merge(document.path().toString(), 1, Integer::sum);
            }
        }
        int stated = treated.size();
        int describeSeveral = 0;
        int describedMost = 0;
        String describesMost = "";
        for (Map.Entry<String,Integer> document : subjects.entrySet()) {
            if (document.getValue() > 1) {
                describeSeveral++;
            }
            if (document.getValue() > describedMost) {
                describedMost = document.getValue();
                describesMost = document.getKey();
            }
        }

        StringBuilder text = new StringBuilder();
        text.append(readings.size()).append(" of ").append(documents.size())
                .append(" documents state a relationship the reference implementation reads\n");
        text.append(silent(readings))
                .append(" of them state one an edge could hold and sbomble holds none\n");
        text.append(stated).append(" relationships stated\n");
        text.append(describeSeveral).append(" documents describe more than one element, at most ")
                .append(describedMost).append(" in ").append(describesMost)
                .append("; sbomble keeps one root\n\n");

        text.append(String.format(SUMMARY, "treatment", "documents", "relationships"));
        for (Treatment treatment : Treatment.values()) {
            Usage usage = byTreatment.getOrDefault(treatment.label(), new Usage());
            text.append(String.format(SUMMARY, treatment.label(),
                    Integer.toString(usage.documents.size()), Integer.toString(usage.relationships)));
        }
        text.append('\n').append(table("by type", byType));
        text.append('\n').append(table("by tool", byTool));
        return text.toString();
    }

    /** Counts one relationship of one kind, and the document and the treatment it was given. */
    private static void count(Map<String,Usage> kinds, String kind, Document document,
                              Treatment treatment) {
        Usage usage = kinds.computeIfAbsent(kind, key -> new Usage());
        usage.documents.add(document.path().toString());
        usage.relationships++;
        usage.treatments.merge(treatment, 1, Integer::sum);
    }

    /**
     * How many documents state a relationship an edge could hold and sbomble holds none.
     *
     * <p>Only the relationships that are not {@link Treatment#unreachable()} count: a document whose
     * every relationship has a file or the document itself as an end gives sbomble nothing to hold, so
     * holding nothing is not it reading nothing.</p>
     */
    public static int silent(List<Reading> readings) {
        int silent = 0;
        for (Reading reading : readings) {
            if (reading.sbomble().isEmpty() && reachable(reading)) {
                silent++;
            }
        }
        return silent;
    }

    /** Whether a document states a relationship a comparison of edges can reach. */
    private static boolean reachable(Reading reading) {
        for (Stated relationship : reading.stated()) {
            if (!reading.treatment(relationship).unreachable()) {
                return true;
            }
        }
        return false;
    }

    /** One table of the summary, a kind of relationship to a line, the most stated first. */
    private static String table(String heading, Map<String,Usage> kinds) {
        StringBuilder text = new StringBuilder(String.format(SUMMARY, heading, "documents",
                "relationships"));
        kinds.entrySet().stream()
                .sorted((one, other) -> other.getValue().relationships - one.getValue().relationships)
                .forEach(kind -> text.append(String.format(SUMMARY, kind.getKey(),
                        Integer.toString(kind.getValue().documents.size()),
                        Integer.toString(kind.getValue().relationships)))
                        .append(treatments(kind.getValue())));
        return text.toString();
    }

    /** What became of the relationships of one kind, a treatment to a line under it. */
    private static String treatments(Usage usage) {
        StringBuilder text = new StringBuilder();
        usage.treatments.forEach((treatment, count) ->
                text.append(String.format(SUMMARY, "    " + treatment.label(), "",
                        Integer.toString(count))));
        return text.toString();
    }

    /** How much of one kind of relationship the corpus holds. Mutable: it is filled while counting. */
    private static final class Usage {
        private final Set<String> documents = new LinkedHashSet<>();
        private final Map<Treatment,Integer> treatments = new LinkedHashMap<>();
        private int relationships;
    }

    /**
     * Reads the corpus with both readers and writes the report. From the repository root:
     *
     * <pre>mvn -Pcorpus -pl corpus-oracle -am test-compile \
     *   dependency:build-classpath -Dmdep.outputFile=target/cp.txt
     * java -cp "corpus-oracle/target/classes:server/target/classes:spi/target/classes:\
     *   $(cat corpus-oracle/target/cp.txt)" \
     *   io.sbomble.corpus.relationships.RelationshipReport corpus-oracle/corpus target/relationships</pre>
     *
     * <p>The parser comes from the reactor's class directories rather than from the installed
     * {@code sbomble-server} jar, which is repackaged and holds its classes under {@code BOOT-INF}
     * where a classpath cannot see them. That is also why this is not run with {@code exec:java},
     * which the command line runs in every module of the reactor, the parent first.</p>
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("usage: RelationshipReport <corpus> [report directory]");
            System.exit(2);
        }
        Path directory = Path.of(args.length > 1 ? args[1] : "relationship-report");

        List<Document> documents = Corpus.documents(Path.of(args[0]));
        List<Reading> readings = readings(documents);
        List<Treated> treated = treated(readings);

        Files.createDirectories(directory);
        for (Treatment treatment : Treatment.values()) {
            if (treatment != Treatment.UNREACHABLE_FILE) {
                Files.writeString(directory.resolve(fileName(treatment)), lines(treated, treatment));
            }
        }
        Files.writeString(directory.resolve("invented.txt"), invented(readings));
        String summary = summary(documents, readings, treated);
        Files.writeString(directory.resolve("summary.txt"), summary);

        System.out.print(summary);
        System.out.println(directory);
    }
}
