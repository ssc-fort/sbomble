/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Tests for the rendering of a result as markdown: which tables are written, which columns they keep,
 * and what becomes of a cell the analysis wrote awkwardly.
 *
 * @author jens dietrich
 */
public class ReportsTest {

    private static Finding finding(List<String> nodes, String kind, String description,
            Map<String,Object> values, List<String> context, Severity severity) {
        return new Finding(nodes, kind, description, values, context, severity);
    }

    private static Map<String,Object> values(Object... pairs) {
        Map<String,Object> values = new LinkedHashMap<>();
        for (int at = 0; at < pairs.length; at += 2) {
            values.put((String) pairs[at], pairs[at + 1]);
        }
        return values;
    }

    /** A result with nothing to say renders as nothing. */
    @Test
    public void testAnEmptyResultRendersAsNothing() {
        assertEquals("", Reports.markdown(new Result(null, List.of())));
    }

    /** A summary with no findings is the summary, as the analysis wrote it. */
    @Test
    public void testASummaryIsWrittenAsItWasGiven() {
        assertEquals("41 components checked, 12 flagged\n",
                Reports.markdown(new Result("41 components checked, 12 flagged", List.of())));
    }

    /** A kind is a heading, and its findings are the rows of one table. */
    @Test
    public void testAKindIsATableOfItsFindings() {
        Result result = new Result(null, List.of(
                finding(List.of("pkg:pypi/app@1.0"), "gpl-license", "GPL-3.0 under an MIT component",
                        Map.of(), List.of(), Severity.ERROR),
                finding(List.of("pkg:pypi/zlib@1.2"), "gpl-license", "GPL-2.0 under an MIT component",
                        Map.of(), List.of(), Severity.WARN)));
        assertEquals("""
                ## gpl license

                | severity | nodes | description |
                | --- | --- | --- |
                | `ERROR` | `pkg:pypi/app@1.0` | GPL-3.0 under an MIT component |
                | `WARN` | `pkg:pypi/zlib@1.2` | GPL-2.0 under an MIT component |
                """, Reports.markdown(result));
    }

    /** One table per kind, in the order the kinds first appear, not the order the findings came in. */
    @Test
    public void testATablePerKindInTheOrderTheKindsAppear() {
        Result result = new Result(null, List.of(
                finding(List.of("a"), "second", "b", Map.of(), List.of(), Severity.INFO),
                finding(List.of("c"), "first", "d", Map.of(), List.of(), Severity.INFO),
                finding(List.of("e"), "second", "f", Map.of(), List.of(), Severity.INFO)));
        assertEquals("""
                ## second

                | severity | nodes | description |
                | --- | --- | --- |
                | `INFO` | `a` | b |
                | `INFO` | `e` | f |

                ## first

                | severity | nodes | description |
                | --- | --- | --- |
                | `INFO` | `c` | d |
                """, Reports.markdown(result));
    }

    /** A key a later finding introduces is appended, and the findings before it leave the cell empty. */
    @Test
    public void testAKeyIntroducedLateIsTheLastColumn() {
        Result result = new Result(null, List.of(
                finding(List.of("a"), "versions-behind", "b", values("behind", 2), List.of(), null),
                finding(List.of("c"), "versions-behind", "d", values("behind", 4, "source", "deps.dev"),
                        List.of(), null)));
        assertEquals("""
                ## versions behind

                | nodes | description | behind | source |
                | --- | --- | --- | --- |
                | `a` | b | 2 |  |
                | `c` | d | 4 | deps.dev |
                """, Reports.markdown(result));
    }

    /** A finding's own key order does not reorder the columns the first one set. */
    @Test
    public void testTheFirstFindingSetsTheColumnOrder() {
        Result result = new Result(null, List.of(
                finding(List.of("a"), "versions-behind", "b", values("behind", 2, "unit", "major"),
                        List.of(), null),
                finding(List.of("c"), "versions-behind", "d", values("unit", "minor", "behind", 1),
                        List.of(), null)));
        assertEquals("""
                ## versions behind

                | nodes | description | behind | unit |
                | --- | --- | --- | --- |
                | `a` | b | 2 | major |
                | `c` | d | 1 | minor |
                """, Reports.markdown(result));
    }

    /** A key is headed as lowercase words: camelCase, acronyms, underscores and hyphens are split. */
    @Test
    public void testAKeyIsHeadedAsWords() {
        assertEquals("spdx listed", Reports.heading("spdxListed"));
        assertEquals("spdx listed", Reports.heading("SPDXListed"));
        assertEquals("spdx listed", Reports.heading("spdx_listed"));
        assertEquals("spdx listed", Reports.heading("spdx-listed"));
        assertEquals("months since", Reports.heading("monthsSince"));
        assertEquals("dependent repos", Reports.heading("dependentRepos"));
        assertEquals("cvss3 score", Reports.heading("cvss3Score"));
        assertEquals("behind", Reports.heading("behind"));
        assertEquals("behind", Reports.heading("Behind"));
        assertEquals("_", Reports.heading("_"));
    }

    /** The heading of a column is the key as words, the cells are still read by the key. */
    @Test
    public void testAValueColumnIsHeadedAsWords() {
        Result result = new Result(null, List.of(
                finding(List.of("MIT"), "permissive", "b", values("components", 2, "spdxListed", true),
                        List.of(), null)));
        assertEquals("""
                ## permissive

                | nodes | description | components | spdx listed |
                | --- | --- | --- | --- |
                | `MIT` | b | 2 | true |
                """, Reports.markdown(result));
    }

    /** Findings about the document have no nodes, so there is no nodes column. */
    @Test
    public void testADocumentFindingHasNoNodesColumn() {
        Result result = new Result(null, List.of(
                finding(List.of(), "minimum-elements", "no supplier is named", Map.of(), List.of(),
                        Severity.ERROR)));
        assertEquals("""
                ## minimum elements

                | severity | description |
                | --- | --- |
                | `ERROR` | no supplier is named |
                """, Reports.markdown(result));
    }

    /** Context is the last column, and the places of one finding share its cell. */
    @Test
    public void testContextIsTheLastColumn() {
        Result result = new Result(null, List.of(
                finding(List.of("a"), "unknown-license", "the license is not SPDX listed", Map.of(),
                        List.of("/components/3/licenses/0", "/components/4/licenses/0"), Severity.WARN)));
        assertEquals("""
                ## unknown license

                | severity | nodes | description | context |
                | --- | --- | --- | --- |
                | `WARN` | `a` | the license is not SPDX listed | `/components/3/licenses/0`, \
                `/components/4/licenses/0` |
                """, Reports.markdown(result));
    }

    /** A pipe would end the cell, so it is escaped, and a line break would end the row. */
    @Test
    public void testACellCannotEndItsOwnRowOrTable() {
        Result result = new Result(null, List.of(
                finding(List.of("a"), "expression", "MIT | Apache-2.0 is not an expression",
                        values("stated", "MIT\n| Apache-2.0"), List.of(), Severity.WARN)));
        assertEquals("""
                ## expression

                | severity | nodes | description | stated |
                | --- | --- | --- | --- |
                | `WARN` | `a` | MIT \\| Apache-2.0 is not an expression | MIT \\| Apache-2.0 |
                """, Reports.markdown(result));
    }

    /** A finding with nothing but a description is a table of one column. */
    @Test
    public void testADescriptionIsTheOnlyColumnLeft() {
        Result result = new Result(null, List.of(
                finding(List.of(), "minimum-elements", "no supplier is named", Map.of(), List.of(),
                        null)));
        assertEquals("""
                ## minimum elements

                | description |
                | --- |
                | no supplier is named |
                """, Reports.markdown(result));
    }

    /** A heading cannot end its own row either, so a kind and a key are written as a cell is. */
    @Test
    public void testAHeadingCannotEndItsOwnRow() {
        Result result = new Result(null, List.of(
                finding(List.of(), "a | kind", "b", values("a | key", 1), List.of(), null)));
        assertEquals("""
                ## a | kind

                | description | a \\| key |
                | --- | --- |
                | b | 1 |
                """, Reports.markdown(result));
    }

    /** The summary comes before the tables. */
    @Test
    public void testTheSummaryComesFirst() {
        Result result = new Result("1 component flagged", List.of(
                finding(List.of("a"), "gpl-license", "b", Map.of(), List.of(), Severity.ERROR)));
        assertEquals("""
                1 component flagged

                ## gpl license

                | severity | nodes | description |
                | --- | --- | --- |
                | `ERROR` | `a` | b |
                """, Reports.markdown(result));
    }
}
