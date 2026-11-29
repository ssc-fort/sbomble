/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.sbomble.model.Location;
import io.sbomble.model.Node;

import java.io.IOException;
import java.util.IdentityHashMap;
import java.util.Map;

/**
 * Where the elements of a parsed document were written: the lines of the source document each part of the
 * parse tree came from.
 *
 * <p>A parse tree says what a document contains and nothing about how it was laid out -- jackson builds a
 * {@link JsonNode} without a position, and a DOM element has no line number either. This index is built
 * while a document is read and holds that information beside the tree, so that a parser can record, for
 * every node of the domain model it creates, the lines of the entry it was created from (see
 * {@link #addTo(Node, JsonNode)} and {@link io.sbomble.model.Location}).</p>
 *
 * <p>The index is keyed by <em>identity</em>: two entries of a document that happen to be written
 * identically are equal as parse trees and are still two entries in two places, which is the whole point
 * of recording where they are. It is used while a document is imported and is not kept afterwards -- what
 * survives is the locations the model nodes carry.</p>
 *
 * @author jens dietrich
 */
public final class Locations {

    /** An index that knows nothing, for a document whose layout is not recovered. */
    public static final Locations NONE = new Locations();

    private final Map<JsonNode,Location> byNode = new IdentityHashMap<>();

    /** Records where a part of the parse tree was written. */
    public void record(JsonNode node, Location location) {
        if (node != null && location != null && this != NONE) {
            byNode.put(node, location);
        }
    }

    /** Records where a part of the parse tree was written, given the first and the last line it spans. */
    public void record(JsonNode node, int firstLine, int lastLine) {
        if (node == null || firstLine < 1 || lastLine < firstLine) {
            return;
        }
        record(node, new Location(firstLine, lastLine));
    }

    /** Where a part of the parse tree was written, null if this is not known. */
    public Location of(JsonNode node) {
        return node == null ? null : byNode.get(node);
    }

    /**
     * Records on a node of the domain model where the entry it was imported from was written. Does
     * nothing if the location of that entry is not known, so a node is simply without one rather than
     * carrying a location that was guessed.
     */
    public void addTo(Node target, JsonNode source) {
        if (target == null) {
            return;
        }
        Location location = of(source);
        if (location != null) {
            target.addLocation(location);
        }
    }

    /**
     * Records on a node of the domain model where an entry was written, falling back to a surrounding
     * element where the entry itself has no location of its own -- a license that a document declares as
     * a string in a field of a package is located by that field, and by the package if the field has no
     * location either.
     */
    public void addTo(Node target, JsonNode source, JsonNode fallback) {
        if (target == null) {
            return;
        }
        Location location = of(source);
        if (location == null) {
            location = of(fallback);
        }
        if (location != null) {
            target.addLocation(location);
        }
    }

    public boolean isEmpty() {
        return byNode.isEmpty();
    }

    public int size() {
        return byNode.size();
    }

    // ------------------------------------------------------------------ reading JSON

    /**
     * Reads a JSON document into a parse tree, recording the lines every object, array and string of it
     * was written on.
     *
     * <p>This is what {@link com.fasterxml.jackson.databind.ObjectMapper#readTree(byte[])} does, with the
     * positions the streaming parser reports kept rather than dropped: the first line of a value is the
     * line its first token is on, the last line of an object or an array is the line its closing bracket
     * is on. The nodes of the tree are built here rather than by the mapper so that each of them is a
     * fresh object -- jackson shares the instances it uses for some values, and a shared instance cannot
     * say where it came from.</p>
     *
     * @param mapper the mapper whose factory reads the document
     * @param content the document
     * @param locations the index the positions are recorded in
     * @return the root of the parse tree
     * @throws IOException if the document is not well formed JSON
     */
    public static JsonNode readJson(ObjectMapper mapper, byte[] content, Locations locations)
            throws IOException {
        try (JsonParser parser = mapper.getFactory().createParser(content)) {
            if (parser.nextToken() == null) {
                throw new IOException("the document is empty");
            }
            return read(parser, mapper.getNodeFactory(), locations);
        }
    }

    /** Reads the value the parser is positioned on, and everything below it. */
    private static JsonNode read(JsonParser parser, JsonNodeFactory nodes, Locations locations)
            throws IOException {
        JsonToken token = parser.currentToken();
        int firstLine = parser.currentTokenLocation().getLineNr();
        if (token == JsonToken.START_OBJECT) {
            ObjectNode object = nodes.objectNode();
            while (parser.nextToken() != JsonToken.END_OBJECT) {
                String field = parser.currentName();
                parser.nextToken();
                object.set(field, read(parser, nodes, locations));
            }
            locations.record(object, firstLine, parser.currentLocation().getLineNr());
            return object;
        }
        if (token == JsonToken.START_ARRAY) {
            ArrayNode array = nodes.arrayNode();
            while (parser.nextToken() != JsonToken.END_ARRAY) {
                array.add(read(parser, nodes, locations));
            }
            locations.record(array, firstLine, parser.currentLocation().getLineNr());
            return array;
        }
        if (token == JsonToken.VALUE_STRING) {
            // built rather than taken from the factory: TextNode.valueOf shares the instance it returns
            // for the empty string, and a shared instance cannot carry a position
            TextNode text = new TextNode(parser.getText());
            locations.record(text, firstLine, parser.currentLocation().getLineNr());
            return text;
        }
        if (token == JsonToken.VALUE_NUMBER_INT) {
            return parser.getNumberType() == JsonParser.NumberType.BIG_INTEGER
                    ? nodes.numberNode(parser.getBigIntegerValue())
                    : nodes.numberNode(parser.getLongValue());
        }
        if (token == JsonToken.VALUE_NUMBER_FLOAT) {
            return parser.getNumberType() == JsonParser.NumberType.BIG_DECIMAL
                    ? nodes.numberNode(parser.getDecimalValue())
                    : nodes.numberNode(parser.getDoubleValue());
        }
        if (token == JsonToken.VALUE_TRUE) {
            return nodes.booleanNode(true);
        }
        if (token == JsonToken.VALUE_FALSE) {
            return nodes.booleanNode(false);
        }
        if (token == JsonToken.VALUE_NULL) {
            return nodes.nullNode();
        }
        // VALUE_EMBEDDED_OBJECT and anything a future token adds: read it the way the mapper would
        return parser.readValueAsTree();
    }
}
