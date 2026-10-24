package io.sbomble.corpus;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CsvTest {

    @Test
    void writesTheColumnsAndThenARowToALine() {
        assertEquals("\"document\",\"tool\"\n\"a.json\",\"syft\"\n\"b.json\",\"ort\"\n",
                Csv.of(List.of("document", "tool"),
                        List.of(List.of("a.json", "syft"), List.of("b.json", "ort"))));
    }

    @Test
    void writesTheColumnsAloneWhereThereAreNoRows() {
        assertEquals("\"document\"\n", Csv.of(List.of("document"), List.of()));
    }

    /** A quote in a field is written as two, so that a field holding one does not end the field. */
    @Test
    void writesAQuoteOfAFieldAsTwo() {
        assertEquals("\"cdx#to\"\"ol#r.json\"\n", Csv.line(List.of("cdx#to\"ol#r.json")));
    }

    /** A field holding a separator needs no escaping of its own, because every field is quoted. */
    @Test
    void quotesAFieldWhetherOrNotItHoldsASeparator() {
        assertEquals("\"MIT OR Apache-2.0\",\"a, b\"\n", Csv.line(List.of("MIT OR Apache-2.0", "a, b")));
    }
}
