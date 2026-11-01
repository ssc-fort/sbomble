package io.sbomble.corpus;

import io.sbomble.LinkResolver;
import io.sbomble.MermaidGenerator;
import io.sbomble.SBOMParser;
import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.License;
import io.sbomble.model.Metadata;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import io.sbomble.sbom.LicenseExpressions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Scratch. The whole-corpus invariants of the suite, over every document rather than the nine fixtures,
 * collecting what fails instead of stopping at the first document that fails. One pass, one model per
 * document, every invariant checked on it.
 *
 * <p>Run from the repository root:</p>
 *
 * <pre>mvn -Pcorpus -pl corpus-oracle -am test -Dtest=ScratchCorpusTest -Dcorpus=/path/to/corpus</pre>
 *
 * <p>Without <code>-Dcorpus</code> it is skipped, so it is not a gate: it reports, and the counts are
 * the finding. Delete when the survey is done.</p>
 */
class ScratchCorpusTest {

    /** How many documents to name per invariant in the report. */
    private static final int EXAMPLES = 100000;

    private final MermaidGenerator generator = new MermaidGenerator();
    private final LinkResolver resolver = new LinkResolver();

    /** Every failure of one invariant: how many documents, and the first few with what went wrong. */
    private static final class Violations {

        private final List<String> examples = new ArrayList<>();
        private int documents;
        private int occurrences;
        private String lastDocument;

        private void add(String document, String detail) {
            occurrences++;
            if (!document.equals(lastDocument)) {
                documents++;
                lastDocument = document;
            }
            if (examples.size() < EXAMPLES) {
                examples.add(document + ": " + detail);
            }
        }
    }

    @EnabledIf("corpusAvailable")
    @Test
    public void testTheInvariantsOverTheWholeCorpus() throws IOException {
        Map<String,Violations> violations = new LinkedHashMap<>();
        Path root = corpus();
        int documents = 0;
        int modelled = 0;
        long started = System.currentTimeMillis();

        for (Document corpusDocument : Corpus.documents(root)) {
            String document = root.relativize(corpusDocument.path()).toString();
            documents++;
            DomainModel model = new DomainModel();
            try {
                new SBOMParser().parse(corpusDocument.path(), model);
            } catch (Throwable x) {
                record(violations, "the document is imported", document, message(x));
                continue;
            }
            modelled++;
            checkTheSbom(violations, document, model);
            checkTheLicenses(violations, document, model);
            checkTheComponents(violations, document, model);
            checkTheFigure(violations, document, model);
            checkTheLinks(violations, document, model);
        }

        report(documents, modelled, System.currentTimeMillis() - started, violations);
        assertTrue(documents > 0, "no document was surveyed");
    }

    // ---------------------------------------------------------------- the invariants

    /** SBOMParserTest.testTheSha256OfEveryDocumentIsRecorded, MetadataTest, on the model. */
    private void checkTheSbom(Map<String,Violations> violations, String document, DomainModel model) {
        Sbom sbom = model.getSbom();
        String sha256 = sbom.getSha256();
        if (sha256 == null || !sha256.matches("[0-9a-f]{64}")) {
            record(violations, "the sha256 is recorded", document, "the checksum is " + sha256);
        }
        if (!sha256String(sbom).equals(sha256)) {
            record(violations, "the sha256 is a property too", document,
                    "the property is " + sha256String(sbom));
        }

        Metadata metadata = sbom.getMetadata();
        if (metadata == null) {
            record(violations, "the document has metadata", document, "no metadata");
            return;
        }
        if (!"CycloneDX".equals(metadata.getFormat()) && !"SPDX".equals(metadata.getFormat())) {
            record(violations, "the document has metadata", document,
                    "the format is " + metadata.getFormat());
        }
        if (metadata.getFormatVersion() == null) {
            record(violations, "the document has metadata", document, "no format version");
        }
        if (metadata.isEmpty()) {
            record(violations, "the document has metadata", document, "no metadata entries");
        }

        String summary = sbom.getMetadataSummary(Locale.US);
        if (summary == null || summary.trim().isEmpty()) {
            record(violations, "the document summarises", document, "no summary");
            return;
        }
        if (summary.split("\\n").length != 1) {
            record(violations, "the document summarises", document, "more than one line");
        }
        if (!summary.startsWith("[" + sbom.getFormat() + " ")) {
            record(violations, "the document summarises", document, summary);
        }
        for (String part : new String[] {"](http", ", created ", ", tools: "}) {
            if (!summary.contains(part)) {
                record(violations, "the document summarises", document,
                        "no \"" + part + "\" in " + summary);
            }
        }
    }

    /** LicensesTest.testEveryLicenseOfEveryDocumentNamesALicense. */
    private void checkTheLicenses(Map<String,Violations> violations, String document, DomainModel model) {
        for (License license : model.getLicenses().values()) {
            String id = license.getId();
            if (!LicenseExpressions.namesALicense(id)) {
                record(violations, "an imported license names a license", document, id + " names none");
            }
            if (id.matches("(?i)(v|ver|version)\\.?\\s*\\d[\\d.]*")) {
                record(violations, "an imported license names a license", document, id + " is a version");
            }
            if (id.contains(" OR ") || id.contains(" AND ")) {
                record(violations, "an imported license names a license", document,
                        id + " is an unsplit expression");
            }
            if (id.contains("\"")) {
                record(violations, "an imported license names a license", document,
                        id + " is a piece of a quoted name");
            }
            if (id.startsWith("(") || id.endsWith(")")) {
                record(violations, "an imported license names a license", document,
                        id + " is not unwrapped");
            }
            if (id.trim().length() != id.length()) {
                record(violations, "an imported license names a license", document,
                        id + " is not trimmed");
            }
        }
    }

    /** LicensesTest.testTheLicenseFieldIsNotAComponentProperty. */
    private void checkTheComponents(Map<String,Violations> violations, String document,
                                    DomainModel model) {
        List<Component> components = new ArrayList<>(model.getComponents().values());
        components.addAll(model.getDuplicatedComponents());
        for (Component component : components) {
            for (String field : new String[] {"licenseExpression", "licenses", "licenseConcluded",
                    "licenseDeclared"}) {
                if (component.getProperty(field) != null) {
                    record(violations, "no component keeps a license field", document,
                            component.getId() + " keeps " + field);
                }
            }
        }
    }

    /**
     * MermaidGeneratorTest.testEveryComponentOccursInTheFigure, testEveryLicenseOccursInTheFigure and
     * testNoNodeIsALink.
     */
    private void checkTheFigure(Map<String,Violations> violations, String document, DomainModel model) {
        String mermaid;
        try {
            mermaid = generator.generate(model.getSbom());
        } catch (Exception x) {
            record(violations, "the figure is generated", document, message(x));
            return;
        }
        for (Component component : model.getComponents().values()) {
            String label = label(component);
            if (!mermaid.contains(label)) {
                record(violations, "every component occurs in the figure", document,
                        component.getId() + " (label " + label + ")");
            }
        }
        for (String license : model.getLicenses().keySet()) {
            if (!mermaid.contains(escape(license) + "\"])")) {
                record(violations, "every license occurs in the figure", document, license);
            }
        }
        if (mermaid.contains("click ") || mermaid.contains("_blank")) {
            record(violations, "no node of the figure is a link", document, "the figure carries a click");
        }
    }

    /** LinkResolverTest.testTheCorpusIsResolvedWithoutSurprises. */
    private void checkTheLinks(Map<String,Violations> violations, String document, DomainModel model) {
        for (Component component : model.getComponents().values()) {
            check(violations, document, component.getId(), url(violations, document, component));
        }
        for (Vulnerability vulnerability : model.getVulnerabilities().values()) {
            check(violations, document, vulnerability.getId(),
                    resolver.forVulnerability(vulnerability));
        }
        for (License license : model.getLicenses().values()) {
            check(violations, document, license.getId(), resolver.forLicense(license));
        }
    }

    private String url(Map<String,Violations> violations, String document, Component component) {
        try {
            return resolver.forComponent(component);
        } catch (Exception x) {
            record(violations, "the resolver does not fail", document,
                    component.getId() + ": " + message(x));
            return null;
        }
    }

    private void check(Map<String,Violations> violations, String document, String id, String url) {
        if (url != null && !url.startsWith("https://") && !url.startsWith("http://")) {
            record(violations, "what the resolver returns is a url", document, id + " is linked to " + url);
        }
    }

    // ---------------------------------------------------------------- helpers

    /** The label the figure uses for a component, the rule MermaidGeneratorTest follows. */
    private String label(Component component) {
        String name = component.getName();
        String version = component.getVersion();
        String label = name == null || name.trim().isEmpty() ? component.getId()
                     : (version == null || version.trim().isEmpty() ? name : name + "@" + version);
        return escape(label);
    }

    private String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                    .replace("\"", "&quot;");
    }

    private String sha256String(Sbom sbom) {
        String property = sbom.getStringProperty(Sbom.SHA256);
        return property == null ? "" : property;
    }

    private String message(Throwable x) {
        String message = x.getMessage();
        return x.getClass().getSimpleName() + (message == null ? "" : ": " + message);
    }

    private void record(Map<String,Violations> violations, String invariant, String document,
                        String detail) {
        violations.computeIfAbsent(invariant, name -> new Violations()).add(document, detail);
    }

    private void report(int documents, int modelled, long millis, Map<String,Violations> violations) {
        StringBuilder report = new StringBuilder();
        report.append("\n==== corpus survey ====\n");
        report.append(documents).append(" documents, ").append(modelled).append(" imported, in ")
              .append(millis / 1000).append("s\n");
        if (violations.isEmpty()) {
            report.append("every invariant holds\n");
        }
        for (Map.Entry<String,Violations> entry : violations.entrySet()) {
            Violations failures = entry.getValue();
            report.append('\n').append(entry.getKey()).append(" -- ").append(failures.documents)
                  .append(" documents, ").append(failures.occurrences).append(" occurrences\n");
            for (String example : failures.examples) {
                report.append("    ").append(example).append('\n');
            }
        }
        System.out.println(report);
    }

    static boolean corpusAvailable() {
        return corpus() != null;
    }

    /** The corpus path from system property */
    private static Path corpus() {
        String property = System.getProperty("corpus");
        if (property == null || property.isBlank() || "${corpus}".equals(property)) {
            return null;
        }
        Path root = Path.of(property);
        return Files.isDirectory(root) ? root : null;
    }
}
