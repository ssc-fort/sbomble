/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import io.sbomble.model.Node;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Helpers to read JSON encoded SBOMs, and to transfer JSON values into node properties.
 *
 * @author jens dietrich
 */
public final class Json {

    private Json() {}

    /** The text value of a field, or null if the field is missing, null or not a value. */
    public static String text(JsonNode parent, String field) {
        if (parent == null) {
            return null;
        }
        JsonNode node = parent.get(field);
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isValueNode()) {
            String value = node.asText();
            return value == null || value.trim().isEmpty() ? null : value;
        }
        return null;
    }

    /** The child object / array of a field, or null. */
    public static JsonNode child(JsonNode parent, String field) {
        if (parent == null) {
            return null;
        }
        JsonNode node = parent.get(field);
        return node == null || node.isNull() || node.isMissingNode() ? null : node;
    }

    /** The elements of an array field, an empty list if the field is missing or not an array. */
    public static List<JsonNode> array(JsonNode parent, String field) {
        List<JsonNode> result = new ArrayList<>();
        JsonNode node = child(parent, field);
        if (node != null && node.isArray()) {
            for (JsonNode element : node) {
                result.add(element);
            }
        }
        return result;
    }

    /** The string elements of an array field. */
    public static List<String> strings(JsonNode parent, String field) {
        List<String> result = new ArrayList<>();
        for (JsonNode element : array(parent, field)) {
            if (element.isValueNode()) {
                String value = element.asText();
                if (value != null && !value.trim().isEmpty()) {
                    result.add(value);
                }
            }
        }
        return result;
    }

    /** Converts a JSON node into plain Java values, retaining the order of object fields. */
    public static Object toPlain(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isObject()) {
            Map<String,Object> map = new LinkedHashMap<>();
            Iterator<Map.Entry<String,JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String,JsonNode> field = fields.next();
                Object value = toPlain(field.getValue());
                if (value != null) {
                    map.put(field.getKey(), value);
                }
            }
            return map;
        }
        if (node.isArray()) {
            List<Object> list = new ArrayList<>();
            for (JsonNode element : node) {
                Object value = toPlain(element);
                if (value != null) {
                    list.add(value);
                }
            }
            return list;
        }
        if (node.isBoolean()) {
            return Boolean.valueOf(node.asBoolean());
        }
        if (node.isInt() || node.isLong() || node.isShort()) {
            return Long.valueOf(node.asLong());
        }
        if (node.isNumber()) {
            return Double.valueOf(node.asDouble());
        }
        return node.asText();
    }

    /**
     * Copies the fields of a JSON object into the properties of a node, retaining the order in which the
     * fields occur in the document. Fields listed in <code>skip</code> are not copied -- those are the
     * fields that are represented as relationships in the domain model.
     */
    public static void copyProperties(JsonNode object, Node target, String... skip) {
        if (object == null || !object.isObject()) {
            return;
        }
        Set<String> skipped = new HashSet<>(Arrays.asList(skip));
        Iterator<Map.Entry<String,JsonNode>> fields = object.fields();
        while (fields.hasNext()) {
            Map.Entry<String,JsonNode> field = fields.next();
            if (skipped.contains(field.getKey())) {
                continue;
            }
            Object value = toPlain(field.getValue());
            if (value != null) {
                target.setProperty(field.getKey(), value);
            }
        }
    }
}
