/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.spdx_licenses;

import io.sbomble.spi.Context;
import io.sbomble.spi.Document;
import io.sbomble.spi.ServiceUnavailableException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a license string is mapped onto the licenses of the SPDX license list.
 *
 * <p>The cases are in {@value #MAPPINGS} rather than in this file, one per line, so that a case can be
 * added without touching any code and so that the strings can be kept as the documents write them. Most
 * of them are taken from the documents in sbomble's <code>example-sboms</code>, which is what makes them
 * worth testing: the license field of a real SBOM holds names, wrapped identifiers and things that are
 * not licenses at all.</p>
 *
 * <p>The file groups them into four kinds, and there is a test per kind so that a failure says which
 * kind of mapping broke:</p>
 *
 * <ul>
 * <li><b>simple</b> -- an identifier or a name of the license list, naming one license;</li>
 * <li><b>unversioned</b> -- a name that does not say which version it means, which is ambiguous where
 *     more than one license of the list carries it;</li>
 * <li><b>expression</b> -- a license field written as an expression, of which only the wrapping is
 *     taken off;</li>
 * <li><b>unversioned-expression</b> -- the two together, a wrapped name that does not say which version
 *     it means.</li>
 * </ul>
 *
 * @author jens dietrich
 */
public class SpdxLicenseMappingTest {

    /** Where the cases are, on the test classpath. */
    static final String MAPPINGS = "/license-mapping.tsv";

    /** What a case expects where the license list has nothing for the string. */
    private static final String NO_MATCH = "-";

    /**
     * The fields of a license record that are never answered with: the text of the license over again as
     * html and as templates. Checked for every answer of every category, see {@link #answer(Mapping)}.
     */
    private static final List<String> NOT_RETURNED = List.of(
            "licenseTextHtml",
            "standardLicenseTemplate",
            "standardLicenseHeader",
            "standardLicenseHeaderHtml",
            "standardLicenseHeaderTemplate");

    /** The categories of {@value #MAPPINGS}, each read by a test of its own. */
    private static final String UNVERSIONED_EXPRESSION = "unversioned-expression";
    private static final List<String> CATEGORIES =
            List.of("simple", "unversioned", "expression", UNVERSIONED_EXPRESSION);

    private static SpdxLicenseInfoProvider provider;

    /** One provider for every case: it reads several hundred files to build its index. */
    @BeforeAll
    static void initialiseTheProvider() throws ServiceUnavailableException {
        provider = new SpdxLicenseInfoProvider();
        provider.init(new Context() {
            @Override public Optional<String> setting(String key) { return Optional.empty(); }
            @Override public Optional<Document> document() { return Optional.empty(); }
            @Override public Path workingDirectory() { return Path.of(System.getProperty("java.io.tmpdir")); }
        });
    }

    /** A line of {@value #MAPPINGS}: a license string, and the licenses it is expected to name. */
    record Mapping(String category, String licenseString, List<String> expected, int line) {

        boolean matchesNothing() {
            return expected.isEmpty();
        }

        /** What a failure is reported as, and what the test is named after in a report. */
        @Override
        public String toString() {
            return MAPPINGS + ":" + line + " \"" + licenseString.replace("\n", "\\n") + "\" -> "
                    + (matchesNothing() ? NO_MATCH : String.join(",", expected));
        }
    }

    static List<Mapping> simple() {
        return mappings("simple");
    }

    static List<Mapping> unversioned() {
        return mappings("unversioned");
    }

    static List<Mapping> expression() {
        return mappings("expression");
    }

    static List<Mapping> unversionedExpression() {
        return mappings(UNVERSIONED_EXPRESSION);
    }

    /**
     * An identifier or a name of the license list is the license it names, and nothing else: the answer
     * is the details of that license, as they are, not an array.
     */
    @ParameterizedTest
    @MethodSource("simple")
    public void testASimpleNameOrIdentifier(Mapping mapping) throws Exception {
        Map<String,Object> data = answer(mapping);
        if (data == null) {
            return;
        }
        assertFalse(data.containsKey(SpdxLicenseInfoProvider.CANDIDATES),
                mapping + ": one license was expected, not an ambiguous answer with candidates");
        assertEquals(mapping.expected(), List.of(String.valueOf(data.get("licenseId"))), mapping.toString());
    }

    /**
     * A name that does not say which version of the license it means is ambiguous where more than one
     * license carries it: the answer says so and offers them as candidates. A version spdx has deprecated
     * is left out where the family has versions that are not.
     */
    @ParameterizedTest
    @MethodSource("unversioned")
    public void testANameThatDoesNotSayWhichVersion(Mapping mapping) throws Exception {
        Map<String,Object> data = answer(mapping);
        if (data == null) {
            return;
        }
        assertAmbiguous(mapping, data);
        assertEquals(mapping.licenseString().trim(), data.get(SpdxLicenseInfoProvider.MATCHED_NAME),
                mapping + ": the answer says which name was matched");
        assertEquals(mapping.expected(), licenseIds(data), mapping.toString());
    }

    /**
     * A license field written as an expression. The wrapping comes off, so a wrapped identifier resolves;
     * the operators do not, because the server reads an expression before a license node is made of it.
     */
    @ParameterizedTest
    @MethodSource("expression")
    public void testAnExpression(Mapping mapping) throws Exception {
        Map<String,Object> data = answer(mapping);
        if (data == null) {
            return;
        }
        assertEquals(mapping.expected(), licenseIds(data), mapping.toString());
    }

    /**
     * A wrapped name that does not say which version it means: both rules at once. The wrapping comes off
     * first, so the answer is the ambiguous one for the name left over -- and the name it reports as
     * matched is the unwrapped string, which is what tells the two rules apart from either on its own.
     */
    @ParameterizedTest
    @MethodSource("unversionedExpression")
    public void testAWrappedNameThatDoesNotSayWhichVersion(Mapping mapping) throws Exception {
        Map<String,Object> data = answer(mapping);
        if (data == null) {
            return;
        }
        assertAmbiguous(mapping, data);
        assertEquals(mapping.expected(), licenseIds(data), mapping.toString());

        String matched = String.valueOf(data.get(SpdxLicenseInfoProvider.MATCHED_NAME));
        String written = mapping.licenseString();
        assertNotEquals(written, matched,
                mapping + ": the wrapping was expected to come off, leaving a different string");
        assertTrue(written.contains(matched),
                mapping + ": the matched name \"" + matched + "\" is what the wrapping was around");
    }

    /**
     * An answer to an ambiguous name: it says so in a note, and offers the licenses it could be as
     * candidates. The note and the candidates come first, in that order, so that a reader meets the
     * explanation before the licenses it explains.
     */
    private static void assertAmbiguous(Mapping mapping, Map<String,Object> data) {
        assertTrue(data.containsKey(SpdxLicenseInfoProvider.CANDIDATES),
                mapping + ": the licenses the name could mean were expected, as candidates");
        List<String> keys = new ArrayList<>(data.keySet());
        assertEquals(List.of(SpdxLicenseInfoProvider.NOTE, SpdxLicenseInfoProvider.CANDIDATES),
                keys.subList(0, Math.min(2, keys.size())),
                mapping + ": the note and the candidates are the first two entries of the answer");
        String note = String.valueOf(data.get(SpdxLicenseInfoProvider.NOTE));
        assertTrue(note.contains("ambiguous"), mapping + ": the note says the name is ambiguous, not \"" + note + "\"");
        assertTrue(licenses(data).size() > 1,
                mapping + ": a name only one license carries is not ambiguous and is answered with flat");
    }

    /**
     * What the provider answers about the string of a case, null once the case has been settled because
     * it expects no match -- which is asserted here rather than left to the caller.
     */
    private Map<String,Object> answer(Mapping mapping) throws Exception {
        Map<String,Object> data = provider.data(mapping.licenseString());
        assertNotNull(data, mapping + ": a license string is always answered, even an unmatched one");
        assertProvenance(mapping, data);
        if (mapping.matchesNothing()) {
            // the license list has nothing of this name, which is said rather than left unsaid
            assertEquals(SpdxLicenseInfoProvider.UNMATCHED, data.get(SpdxLicenseInfoProvider.STATUS),
                    mapping + ": the answer says the name matched no license of the list");
            assertEquals(List.of(SpdxLicenseInfoProvider.STATUS, SpdxLicenseInfoProvider.PROVENANCE),
                    new ArrayList<>(data.keySet()),
                    mapping + ": an unmatched answer is the status and the provenance, and nothing else");
            return null;
        }
        assertFalse(data.containsKey(SpdxLicenseInfoProvider.STATUS),
                mapping + ": a license that matched is not reported as unmatched");
        for (Map<String,Object> license : licenses(data)) {
            assertNotNull(license.get("licenseText"), mapping + ": a license carries its text");
            for (String dropped : NOT_RETURNED) {
                assertFalse(license.containsKey(dropped),
                        mapping + ": " + dropped + " is not answered with, it is the license text again");
            }
        }
        return data;
    }

    /**
     * Every answer says where the license data came from, and says it last, after the license it is
     * about. The record is the one fetch-data.sh wrote, and it is not repeated inside the
     * candidates of an ambiguous answer -- it is about the data, not about one license of it.
     */
    @SuppressWarnings("unchecked")
    private static void assertProvenance(Mapping mapping, Map<String,Object> data) {
        Object provenance = data.get(SpdxLicenseInfoProvider.PROVENANCE);
        assertNotNull(provenance, mapping + ": the answer says where the license data came from");
        assertTrue(provenance instanceof Map, mapping + ": the provenance is a record, not " + provenance);
        Map<String,Object> record = (Map<String,Object>) provenance;
        assertEquals(List.of("database", "release", "date", "url", "commit"),
                new ArrayList<>(record.keySet()), mapping + ": the provenance names what it should, in order");
        for (Map.Entry<String,Object> field : record.entrySet()) {
            assertTrue(field.getValue() instanceof String && !((String) field.getValue()).isBlank(),
                    mapping + ": the provenance field " + field.getKey() + " has a value");
        }
        assertTrue(String.valueOf(record.get("commit")).matches("[0-9a-f]{40}"),
                mapping + ": the commit is a git hash, not \"" + record.get("commit") + "\"");
        assertTrue(String.valueOf(record.get("url")).endsWith(String.valueOf(record.get("release"))),
                mapping + ": the url is that of the release it names");

        List<String> keys = new ArrayList<>(data.keySet());
        assertEquals(SpdxLicenseInfoProvider.PROVENANCE, keys.get(keys.size() - 1),
                mapping + ": the provenance comes last, after the license it is about");
        Object candidates = data.get(SpdxLicenseInfoProvider.CANDIDATES);
        if (candidates instanceof List) {
            for (Map<String,Object> candidate : (List<Map<String,Object>>) candidates) {
                assertFalse(candidate.containsKey(SpdxLicenseInfoProvider.PROVENANCE),
                        mapping + ": the provenance is about the data, not repeated for every candidate");
            }
        }
    }

    /** The licenses of an answer, the one it is if it is not an array of them. */
    @SuppressWarnings("unchecked")
    private static List<Map<String,Object>> licenses(Map<String,Object> data) {
        Object licenses = data.get(SpdxLicenseInfoProvider.CANDIDATES);
        return licenses instanceof List
                ? (List<Map<String,Object>>) licenses
                : Collections.singletonList(data);
    }

    private static List<String> licenseIds(Map<String,Object> data) {
        List<String> ids = new ArrayList<>();
        for (Map<String,Object> license : licenses(data)) {
            ids.add(String.valueOf(license.get("licenseId")));
        }
        return ids;
    }

    /** The cases of one category, in the order {@value #MAPPINGS} has them. */
    static List<Mapping> mappings(String category) {
        List<Mapping> mappings = new ArrayList<>();
        int number = 0;
        try (InputStream in = SpdxLicenseMappingTest.class.getResourceAsStream(MAPPINGS)) {
            assertNotNull(in, MAPPINGS + " is not on the test classpath");
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                number++;
                if (line.trim().isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] columns = line.split("\t", -1);
                assertEquals(3, columns.length,
                        MAPPINGS + ":" + number + " has " + columns.length + " columns, not 3: " + line);
                if (!columns[0].trim().equals(category)) {
                    continue;
                }
                mappings.add(new Mapping(category, unescape(columns[1]), expected(columns[2]), number));
            }
        }
        catch (IOException cannotRead) {
            throw new AssertionError("cannot read " + MAPPINGS, cannotRead);
        }
        assertFalse(mappings.isEmpty(), MAPPINGS + " has no case of the category " + category);
        return mappings;
    }

    /** The licenses a case expects, empty where it expects the license list to have nothing. */
    private static List<String> expected(String column) {
        String value = column.trim();
        if (value.isEmpty() || NO_MATCH.equals(value)) {
            return List.of();
        }
        List<String> licenses = new ArrayList<>();
        for (String id : value.split(",")) {
            if (!id.trim().isEmpty()) {
                licenses.add(id.trim());
            }
        }
        return licenses;
    }

    /** A license string as the file writes it, with its escapes read. */
    private static String unescape(String value) {
        StringBuilder unescaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c != '\\' || i + 1 == value.length()) {
                unescaped.append(c);
                continue;
            }
            char escaped = value.charAt(++i);
            switch (escaped) {
                case 'n': unescaped.append('\n'); break;
                case 't': unescaped.append('\t'); break;
                case '\\': unescaped.append('\\'); break;
                default: unescaped.append('\\').append(escaped);
            }
        }
        return unescaped.toString();
    }

    /**
     * An id that is not a license string at all. A name the license list does not have is answered with
     * (see {@link #answer(Mapping)}); asking about nothing is a caller that asked nothing, and is the one
     * thing this provider still refuses.
     */
    @org.junit.jupiter.api.Test
    public void testAskingAboutNothing() {
        for (String nothing : new String[] {null, "", "   "}) {
            assertThrows(IllegalArgumentException.class, () -> provider.data(nothing),
                    "asking about " + (nothing == null ? "null" : "\"" + nothing + "\"") + " is asking nothing");
        }
    }

    /**
     * An unmatched name is answered with, not refused: the status says so and the provenance says which
     * release of the license list was looked in. Checked here for a string no license list will ever have,
     * so that the case does not depend on the mapping file.
     */
    @org.junit.jupiter.api.Test
    @SuppressWarnings("unchecked")
    public void testAnUnmatchedNameIsStillAnswered() throws Exception {
        Map<String,Object> data = provider.data("Weird Corp Community License 9000");
        assertEquals(List.of(SpdxLicenseInfoProvider.STATUS, SpdxLicenseInfoProvider.PROVENANCE),
                new ArrayList<>(data.keySet()), "an unmatched answer is the status and the provenance");
        assertEquals(SpdxLicenseInfoProvider.UNMATCHED, data.get(SpdxLicenseInfoProvider.STATUS));
        Map<String,Object> provenance = (Map<String,Object>) data.get(SpdxLicenseInfoProvider.PROVENANCE);
        assertEquals(List.of("database", "release", "date", "url", "commit"),
                new ArrayList<>(provenance.keySet()),
                "an unmatched answer carries the same provenance as a matched one");
        assertEquals(provenance, provider.data("MIT").get(SpdxLicenseInfoProvider.PROVENANCE),
                "the provenance is about the data, so it does not depend on what was asked");
    }

    /** Every case is one of the three kinds the file groups them into, and none is left unread. */
    @org.junit.jupiter.api.Test
    public void testEveryCaseIsReadByATest() throws IOException {
        int cases = 0;
        try (InputStream in = SpdxLicenseMappingTest.class.getResourceAsStream(MAPPINGS)) {
            assertNotNull(in, MAPPINGS + " is not on the test classpath");
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                if (!line.trim().isEmpty() && !line.startsWith("#")) {
                    cases++;
                }
            }
        }
        int read = 0;
        for (String category : CATEGORIES) {
            read += mappings(category).size();
        }
        assertEquals(cases, read, MAPPINGS + " has cases of a category no test reads, the categories are "
                + CATEGORIES);
        assertTrue(cases > 0, MAPPINGS + " has no cases");
    }
}
