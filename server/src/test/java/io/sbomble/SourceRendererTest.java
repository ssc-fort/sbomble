/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Location;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link SourceRenderer}: the SBOM document laid out as a page that can be read, with the lines
 * a node was defined on marked.
 *
 * @author jens dietrich
 */
public class SourceRendererTest {

    private final SourceRenderer renderer = new SourceRenderer();

    private String render(String document, String lines) {
        return renderer.render(document.getBytes(StandardCharsets.UTF_8), "json", "sbom.json", null,
                Location.parseAll(lines));
    }

    // ---------------------------------------------------------------- lines

    /** Every line of the document is a row, numbered from one, and empty lines are lines too. */
    @Test
    public void testEveryLineIsARow() {
        String page = render("one\ntwo\n\nfour\n", null);
        assertTrue(page.contains("id=\"L1\""), page);
        assertTrue(page.contains("id=\"L4\""), page);
        assertFalse(page.contains("id=\"L5\""), page);
    }

    @Test
    public void testSplit() {
        assertArrayEquals(new String[] {"a", "b"}, SourceRenderer.split("a\nb"));
        // a document that ends with a line ending has no further, empty line
        assertArrayEquals(new String[] {"a", "b"}, SourceRenderer.split("a\nb\n"));
        assertArrayEquals(new String[] {"a", "", "b"}, SourceRenderer.split("a\n\nb"));
        assertArrayEquals(new String[] {"a", "b"}, SourceRenderer.split("a\r\nb"));
        assertArrayEquals(new String[] {"a", "b"}, SourceRenderer.split("a\rb"));
        assertArrayEquals(new String[] {""}, SourceRenderer.split(""));
    }

    private void assertArrayEquals(String[] expected, String[] actual) {
        assertEquals(Arrays.asList(expected), Arrays.asList(actual));
    }

    // ---------------------------------------------------------------- marking

    @Test
    public void testTheRequestedLinesAreMarked() {
        String page = render("1\n2\n3\n4\n5\n", "2-4");
        assertTrue(page.contains("<tr class=\"hl start\" id=\"L2\""), page);
        assertTrue(page.contains("<tr class=\"hl\" id=\"L3\""), page);
        assertTrue(page.contains("<tr class=\"hl\" id=\"L4\""), page);
        assertTrue(page.contains("<tr id=\"L1\""), page);
        assertTrue(page.contains("<tr id=\"L5\""), page);
    }

    /** Several ranges, as a node that is declared in several places has. */
    @Test
    public void testSeveralRangesAreMarked() {
        String page = render("1\n2\n3\n4\n5\n6\n", "5,2");
        assertTrue(page.contains("<tr class=\"hl start\" id=\"L2\""), page);
        assertTrue(page.contains("<tr class=\"hl\" id=\"L5\""), page);
        assertTrue(page.contains("<tr id=\"L3\""), page);
        // the first line that is marked is the first one in the document, not the first one asked for
        assertFalse(page.contains("<tr class=\"hl start\" id=\"L5\""), page);
    }

    /** A parameter that names no lines yields the document with nothing marked, not an error. */
    @Test
    public void testNothingIsMarkedWithoutLines() {
        for (String lines : Arrays.asList(null, "", "nonsense")) {
            String page = render("1\n2\n3\n", lines);
            assertFalse(page.contains("class=\"hl"), "marked for lines=" + lines);
        }
    }

    /** Lines beyond the end of the document mark nothing and do not break the page. */
    @Test
    public void testLinesBeyondTheDocument() {
        String page = render("1\n2\n3\n", "99-120");
        assertTrue(page.contains("id=\"L3\""), page);
        assertFalse(page.contains("id=\"L99\""), page);
        assertFalse(page.contains("class=\"hl"), page);
    }

    // ---------------------------------------------------------------- the document itself

    /** The document is shown as it is: nothing is reformatted, and the text is escaped, not changed. */
    @Test
    public void testTheTextIsEscapedAndNotChanged() {
        String page = renderer.render("<bom a=\"1\" b='2' & more>".getBytes(StandardCharsets.UTF_8),
                "xml", "sbom.xml", null, Collections.<Location>emptyList());
        assertTrue(page.contains("&lt;bom a=&quot;1&quot; b=&#39;2&#39; &amp; more&gt;"), page);
    }

    @Test
    public void testEscape() {
        assertEquals("&amp;&lt;&gt;&quot;&#39;", SourceRenderer.escape("&<>\"'"));
        assertEquals("", SourceRenderer.escape(null));
        assertEquals("plain", SourceRenderer.escape("plain"));
    }

    /** JSON is UTF-8, and a byte order mark is not part of the first line. */
    @Test
    public void testDecode() {
        byte[] bom = new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '}'};
        assertEquals("{}", SourceRenderer.decode(bom, "json"));
        assertEquals("äöü", SourceRenderer.decode("äöü".getBytes(StandardCharsets.UTF_8), "json"));
        assertEquals("", SourceRenderer.decode(new byte[0], "json"));
        assertEquals("", SourceRenderer.decode(null, "json"));
    }

    /** An XML document declares its own encoding, and it is read the way it says. */
    @Test
    public void testDecodeXmlInTheEncodingItDeclares() {
        String document = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<bom>ä</bom>";
        byte[] bytes = document.getBytes(StandardCharsets.ISO_8859_1);
        assertEquals(document, SourceRenderer.decode(bytes, "xml"));
        // and an encoding this runtime does not have does not stop the document being shown
        String unknown = "<?xml version=\"1.0\" encoding=\"NOT-A-CHARSET\"?><bom/>";
        assertTrue(SourceRenderer.decode(unknown.getBytes(StandardCharsets.UTF_8), "xml").contains("<bom/>"));
    }

    // ---------------------------------------------------------------- the page

    @Test
    public void testThePageIsSelfContained() {
        String page = render("{}\n", "1");
        assertTrue(page.startsWith("<!doctype html>"), page.substring(0, Math.min(40, page.length())));
        assertTrue(page.contains("<style>"), "no style");
        assertTrue(page.contains("<script>"), "no script");
        // nothing is fetched from anywhere: the page is the document, the style and the script
        assertFalse(page.contains("http://"), "the page loads something over the network");
        assertTrue(page.contains("sbom.json"), "the document is not named");
    }

    @Test
    public void testTheHeaderSaysWhatIsMarked() {
        assertTrue(render("1\n2\n3\n", "2-3").contains("lines 2-3"));
        assertTrue(render("1\n2\n3\n", "2").contains("line 2"));
        assertTrue(render("1\n2\n3\n", "3,1").contains("lines 3,1"));
        assertTrue(render("1\n2\n3\n", null).contains("3 lines"));
    }
}
