/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link Location}: the range of lines a node was defined on, and the textual form the figure
 * and the source endpoint pass it around in.
 *
 * @author jens dietrich
 */
public class LocationTest {

    @Test
    public void testRange() {
        Location location = new Location(12, 30);
        assertEquals(12, location.getFirstLine());
        assertEquals(30, location.getLastLine());
        assertEquals(19, location.getLineCount());
        assertTrue(location.contains(12));
        assertTrue(location.contains(30));
        assertFalse(location.contains(11));
        assertFalse(location.contains(31));
    }

    @Test
    public void testASingleLine() {
        Location location = new Location(7);
        assertEquals(7, location.getFirstLine());
        assertEquals(7, location.getLastLine());
        assertEquals(1, location.getLineCount());
        assertEquals("7", location.toString());
    }

    /** Lines are counted from one, and a range does not end before it starts. */
    @Test
    public void testInvalidRanges() {
        assertThrows(IllegalArgumentException.class, () -> new Location(0, 4));
        assertThrows(IllegalArgumentException.class, () -> new Location(-1));
        assertThrows(IllegalArgumentException.class, () -> new Location(9, 4));
    }

    @Test
    public void testToString() {
        assertEquals("12-30", new Location(12, 30).toString());
        assertEquals("12", new Location(12, 12).toString());
    }

    @Test
    public void testFormat() {
        assertEquals("", Location.format(Collections.<Location>emptyList()));
        assertEquals("", Location.format(null));
        assertEquals("12-30", Location.format(Collections.singletonList(new Location(12, 30))));
        assertEquals("12-30,45",
                Location.format(Arrays.asList(new Location(12, 30), new Location(45))));
    }

    @Test
    public void testParse() {
        assertEquals(new Location(12, 30), Location.parse("12-30"));
        assertEquals(new Location(12), Location.parse("12"));
        assertEquals(new Location(12, 30), Location.parse("  12 - 30 "));
        // a range written the wrong way round still names those lines
        assertEquals(new Location(12, 30), Location.parse("30-12"));
    }

    /** This reads what arrives in a url, so anything that is not a location is ignored. */
    @Test
    public void testParseWhatIsNotALocation() {
        assertNull(Location.parse(null));
        assertNull(Location.parse(""));
        assertNull(Location.parse("   "));
        assertNull(Location.parse("nonsense"));
        assertNull(Location.parse("12-"));
        assertNull(Location.parse("0"));
        assertNull(Location.parse("-3"));
    }

    @Test
    public void testParseAll() {
        assertEquals(Arrays.asList(new Location(12, 30), new Location(45, 48)),
                Location.parseAll("12-30,45-48"));
        assertEquals(Arrays.asList(new Location(12, 30), new Location(45)),
                Location.parseAll("12-30, 45"));
        assertTrue(Location.parseAll(null).isEmpty());
        assertTrue(Location.parseAll("").isEmpty());
        // the parts that do not name lines are left out, the rest is read
        assertEquals(Collections.singletonList(new Location(12, 30)),
                Location.parseAll("12-30,nonsense,,0"));
        // a location that is asked for twice is marked once
        assertEquals(Collections.singletonList(new Location(12, 30)),
                Location.parseAll("12-30,12-30"));
    }

    /** What is written is what can be read back, which is what the figure and the endpoint rely on. */
    @Test
    public void testFormatAndParseAreInverse() {
        List<Location> locations = Arrays.asList(new Location(12, 30), new Location(45), new Location(99, 120));
        assertEquals(locations, Location.parseAll(Location.format(locations)));
    }

    @Test
    public void testIsWithin() {
        assertTrue(new Location(15).isWithin(new Location(12, 30)));
        assertTrue(new Location(12, 30).isWithin(new Location(12, 30)));
        assertFalse(new Location(12, 31).isWithin(new Location(12, 30)));
        assertFalse(new Location(45).isWithin(new Location(12, 30)));
        assertFalse(new Location(45).isWithin(null));
    }

    /**
     * The declarations of a license that belong to a component are the ones inside the entries of that
     * component -- this is what narrows a node several entries declare down to the entry being looked at.
     */
    @Test
    public void testWithin() {
        List<Location> declarations = Arrays.asList(new Location(15), new Location(27), new Location(46));
        List<Location> entries = Arrays.asList(new Location(19, 28), new Location(38, 47));
        assertEquals(Arrays.asList(new Location(27), new Location(46)),
                Location.within(declarations, entries));
        assertTrue(Location.within(declarations, Collections.<Location>emptyList()).isEmpty());
        assertTrue(Location.within(null, entries).isEmpty());
        assertTrue(Location.within(declarations, null).isEmpty());
    }

    @Test
    public void testSorted() {
        List<Location> sorted = Location.sorted(
                Arrays.asList(new Location(45), new Location(12, 30), new Location(12, 20)));
        assertEquals(Arrays.asList(new Location(12, 20), new Location(12, 30), new Location(45)), sorted);
    }

    @Test
    public void testEqualsAndHashCode() {
        assertEquals(new Location(12, 30), new Location(12, 30));
        assertEquals(new Location(12, 30).hashCode(), new Location(12, 30).hashCode());
        assertFalse(new Location(12, 30).equals(new Location(12, 31)));
        assertFalse(new Location(12, 30).equals("12-30"));
    }
}
