package io.sbomble.corpus.licenses;

import io.sbomble.corpus.Corpus;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class LicenseReportTest {

    private static final String CYCLONE_DX = """
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
             "components": [{"type": "library", "name": "a", "version": "1",
                             "licenses": [{"license": {"id": "MIT"}}]},
                            {"type": "library", "name": "b", "version": "1",
                             "licenses": [{"license": {"id": "MIT"}}]}]}""";

    private static final String SPDX = """
            {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
             "name": "t", "documentNamespace": "http://example.com/t",
             "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: t"]},
             "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "downloadLocation": "NOASSERTION",
                           "licenseDeclared": "Bouncy Castle Licence"}]}""";

    private static Map<LicenseValue, Written> counts(Path corpus) throws IOException {
        return LicenseReport.counts(Corpus.documents(corpus));
    }

    /** What one tool wrote a value that many times. */
    private static Written written(long occurrences) {
        return new Written(occurrences, Map.of("tool", occurrences));
    }

    @Test
    void countsEveryOccurrenceOfAValue(@TempDir Path corpus) throws Exception {
        Files.writeString(corpus.resolve("cdx#tool#repository.json"), CYCLONE_DX);
        assertEquals(Map.of(new LicenseValue(Field.CDX_LICENSE_ID, "MIT"), written(2)), counts(corpus));
    }

    @Test
    void readsBothStandards(@TempDir Path corpus) throws Exception {
        Files.writeString(corpus.resolve("cdx#tool#repository.json"), CYCLONE_DX);
        Files.writeString(corpus.resolve("spdx#tool#repository.json"), SPDX);
        assertEquals(
                Map.of(new LicenseValue(Field.CDX_LICENSE_ID, "MIT"), written(2),
                        new LicenseValue(Field.SPDX_LICENSE_DECLARED, "Bouncy Castle Licence"), written(1)),
                counts(corpus));
    }

    @Test
    void bucketsEveryValue() {
        Map<LicenseValue, Written> counts = Map.of(
                new LicenseValue(Field.CDX_LICENSE_ID, "MIT"), written(7),
                new LicenseValue(Field.CDX_LICENSE_NAME, "Bouncy Castle Licence"), written(3));
        assertEquals(
                List.of(Bucket.CONFORMS_AS_WRITTEN, Bucket.NOT_ON_THE_LIST),
                LicenseReport.rows(counts).stream().map(Row::bucket).toList());
    }

    @Test
    void reportsTheValuesTheCorpusWritesMostFirst() {
        Map<LicenseValue, Written> counts = Map.of(
                new LicenseValue(Field.CDX_LICENSE_NAME, "Bouncy Castle Licence"), written(3),
                new LicenseValue(Field.CDX_LICENSE_NAME, "Zeebe Community License v1.1"), written(11));
        assertEquals(List.of(11L, 3L),
                LicenseReport.rows(counts).stream().map(Row::occurrences).toList());
    }

    @Test
    void namesAFileForTheFieldAndTheBucket() {
        Map<LicenseValue, Written> counts =
                Map.of(new LicenseValue(Field.CDX_LICENSE_NAME, "Bouncy Castle Licence"), written(3));
        Map<String, List<Row>> files = LicenseReport.files(LicenseReport.rows(counts));
        assertEquals(1, files.get("cdx-license-name--not-on-the-list.txt").size());
    }

    /** A field that can hold a bucket gets a file whether or not the corpus holds one. */
    @Test
    void writesAFileForWhatTheCorpusDoesNotHold() {
        Map<String, List<Row>> files = LicenseReport.files(List.of());
        assertEquals(List.of(), files.get("cdx-license-id--not-on-the-list.txt"));
        assertEquals(List.of(), files.get("spdx-licenseconcluded--repaired-invalid-expression.txt"));
    }

    /** Every value is in one file, so the files are what the corpus holds. */
    @Test
    void writesEveryValueToOneFile() {
        Map<LicenseValue, Written> counts = Map.of(
                new LicenseValue(Field.CDX_LICENSE_ID, "MIT"), written(7),
                new LicenseValue(Field.CDX_LICENSE_NAME, "Bouncy Castle Licence"), written(3),
                new LicenseValue(Field.SPDX_LICENSE_CONCLUDED, "NOASSERTION"), written(9));
        List<Row> rows = LicenseReport.rows(counts);
        long written = LicenseReport.files(rows).values().stream()
                .mapToLong(LicenseReport::occurrences).sum();
        assertEquals(19L, written);
    }

    /** A field that holds one license cannot hold an expression the document wrote wrong. */
    @Test
    void writesNoFileForWhatAFieldCannotHold() {
        Map<String, List<Row>> files = LicenseReport.files(List.of());
        assertFalse(files.containsKey("cdx-license-id--repaired-invalid-expression.txt"));
        assertFalse(files.containsKey("cdx-license-name--repaired-invalid-expression.txt"));
    }

    @Test
    void bringsTheSpellingsOfOneLicenseTogether() {
        Map<LicenseValue, Written> counts = Map.of(
                new LicenseValue(Field.CDX_LICENSE_NAME, "Public domain"), written(2),
                new LicenseValue(Field.CDX_LICENSE_ID, "MIT"), written(9),
                new LicenseValue(Field.CDX_LICENSE_NAME, "Public Domain"), written(5));
        assertEquals("9\tMIT\ttool 9\n5\tPublic Domain\ttool 5\n2\tPublic domain\ttool 2\n",
                LicenseReport.licenses(LicenseReport.rows(counts)));
    }

    @Test
    void readsNothingFromADocumentSbombleDoesNotAccept(@TempDir Path corpus) throws Exception {
        Files.writeString(corpus.resolve("cdx#tool#repository.json"), "{ this is not json");
        assertEquals(Map.of(), counts(corpus));
    }
}
