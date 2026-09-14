/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * A range of lines of the SBOM source document: where a node was defined.
 *
 * <p>Lines are counted from one and both ends are inclusive, so a component that is written as an object
 * spanning the lines 12 to 30 of the document has the location <code>12-30</code>. A location that spans
 * a single line has the same first and last line.</p>
 *
 * <p>This is provenance and not identity: it says <em>where in the file</em> a node was read from, which
 * is what tells two entries for the same id apart. A document lists a component, a license or a
 * vulnerability more than once, and the nodes the model builds from those entries share an id -- their
 * locations are what differs, and always differ, because two entries cannot occupy the same lines.</p>
 *
 * <p>The textual form is the one the <code>source</code> endpoint takes as its <code>lines</code>
 * parameter: <code>12-30</code> for a range, <code>12</code> for a single line, and a comma separated
 * list for several of them ({@link #format(Collection)}, {@link #parseAll(String)}).</p>
 *
 * @author jens dietrich
 */
public final class Location implements Comparable<Location> {

    private final int firstLine;
    private final int lastLine;

    /**
     * @param firstLine the first line of the range, counted from one
     * @param lastLine the last line of the range, inclusive, never before the first line
     * @throws IllegalArgumentException if the lines are not positive, or the range ends before it starts
     */
    public Location(int firstLine, int lastLine) {
        if (firstLine < 1 || lastLine < 1) {
            throw new IllegalArgumentException("lines are counted from one, got " + firstLine + "-" + lastLine);
        }
        if (lastLine < firstLine) {
            throw new IllegalArgumentException("a location ends where it starts or after it, got "
                    + firstLine + "-" + lastLine);
        }
        this.firstLine = firstLine;
        this.lastLine = lastLine;
    }

    /** A location that spans one line. */
    public Location(int line) {
        this(line, line);
    }

    /** The first line of the document this node is defined on, counted from one. */
    public int getFirstLine() {
        return firstLine;
    }

    /** The last line of the document this node is defined on, inclusive. */
    public int getLastLine() {
        return lastLine;
    }

    public int getLineCount() {
        return lastLine - firstLine + 1;
    }

    public boolean contains(int line) {
        return line >= firstLine && line <= lastLine;
    }

    /** True if this location lies entirely within the other one. */
    public boolean isWithin(Location other) {
        return other != null && firstLine >= other.firstLine && lastLine <= other.lastLine;
    }

    /**
     * The locations of <code>candidates</code> that lie within one of <code>ranges</code>.
     *
     * <p>This is how a node that several entries of a document declare is narrowed down to the entry that
     * is being looked at: the licenses of a component are declared inside the entry of that component, so
     * the sites of a license that lie within the lines of a component are the ones that component
     * declared.</p>
     */
    public static List<Location> within(Collection<Location> candidates, Collection<Location> ranges) {
        List<Location> result = new ArrayList<>();
        if (candidates == null || ranges == null) {
            return result;
        }
        for (Location candidate : candidates) {
            for (Location range : ranges) {
                if (candidate.isWithin(range)) {
                    result.add(candidate);
                    break;
                }
            }
        }
        return result;
    }

    /** <code>12-30</code>, or <code>12</code> where the location spans a single line. */
    @Override
    public String toString() {
        return firstLine == lastLine ? String.valueOf(firstLine) : firstLine + "-" + lastLine;
    }

    /**
     * A comma separated list of locations, in the order they are given, empty if there are none. This is
     * the form the <code>lines</code> parameter of the <code>source</code> endpoint takes, and the form
     * the figure carries as <code>data-loc</code>.
     */
    public static String format(Collection<Location> locations) {
        if (locations == null || locations.isEmpty()) {
            return "";
        }
        StringBuilder text = new StringBuilder();
        for (Location location : locations) {
            if (text.length() > 0) {
                text.append(',');
            }
            text.append(location);
        }
        return text.toString();
    }

    /**
     * Reads a single location, <code>12-30</code> or <code>12</code>.
     *
     * @return the location, or null if the text does not denote one -- this reads what arrives in a url,
     *         so anything that is not a location is ignored rather than rejected
     */
    public static Location parse(String text) {
        if (text == null) {
            return null;
        }
        String trimmed = text.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        int dash = trimmed.indexOf('-');
        try {
            if (dash < 0) {
                int line = Integer.parseInt(trimmed);
                return line < 1 ? null : new Location(line);
            }
            int first = Integer.parseInt(trimmed.substring(0, dash).trim());
            int last = Integer.parseInt(trimmed.substring(dash + 1).trim());
            if (first < 1 || last < 1) {
                return null;
            }
            return first <= last ? new Location(first, last) : new Location(last, first);
        } catch (NumberFormatException x) {
            return null;
        }
    }

    /**
     * Reads a comma separated list of locations, in the order they are written. Parts that do not denote
     * a location are left out, so a parameter that says nothing yields an empty list rather than an error.
     */
    public static List<Location> parseAll(String text) {
        List<Location> locations = new ArrayList<>();
        if (text == null || text.trim().isEmpty()) {
            return locations;
        }
        for (String part : text.split(",")) {
            Location location = parse(part);
            if (location != null && !locations.contains(location)) {
                locations.add(location);
            }
        }
        return locations;
    }

    /** The locations sorted by the line they start on, and then by the line they end on. */
    public static List<Location> sorted(Collection<Location> locations) {
        List<Location> sorted = new ArrayList<>(locations);
        Collections.sort(sorted);
        return sorted;
    }

    @Override
    public int compareTo(Location other) {
        if (firstLine != other.firstLine) {
            return Integer.compare(firstLine, other.firstLine);
        }
        return Integer.compare(lastLine, other.lastLine);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof Location)) {
            return false;
        }
        Location location = (Location) other;
        return firstLine == location.firstLine && lastLine == location.lastLine;
    }

    @Override
    public int hashCode() {
        return 31 * firstLine + lastLine;
    }
}
