/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import jakarta.servlet.http.HttpServletRequest;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Extracts node ids from request URLs.
 *
 * <p>The ids used by the domain model are purls, CPEs, CVE and advisory ids and license short names. Those
 * ids contain characters that are also used to structure a URL, in particular the "/" in purls. The id is
 * therefore taken from the raw (still encoded) request URI: clients can send the id as-is
 * (<code>/components/pkg:maven/org.foo/bar@1.0</code>) or percent-encoded. purl qualifiers -- everything
 * after the "?" -- can be sent as part of the query string, they are appended to the id again.</p>
 *
 * @author jens dietrich
 */
public final class Requests {

    /** query parameters used by the API itself, everything else is treated as part of a purl */
    private static final Set<String> RESERVED = new HashSet<>(
            Arrays.asList("properties", "expand", "limit", "offset", "q", "sbom", "id", "tests",
                    "locale"));

    private Requests() {}

    /**
     * The id addressed by a request, i.e. the part of the path that follows the given prefix.
     *
     * @param request the request
     * @param prefix the path prefix, such as "/components/"
     * @return the decoded id, or null if the request does not address an id
     */
    public static String id(HttpServletRequest request, String prefix) {
        String parameter = request.getParameter("id");
        if (parameter != null && !parameter.trim().isEmpty()) {
            return parameter.trim();
        }
        String uri = request.getRequestURI();
        if (uri == null) {
            return null;
        }
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
            uri = uri.substring(contextPath.length());
        }
        if (!uri.startsWith(prefix)) {
            return null;
        }
        String id = decode(uri.substring(prefix.length()));
        if (id.trim().isEmpty()) {
            return null;
        }
        String qualifiers = qualifiers(request);
        return qualifiers == null ? id : id + "?" + qualifiers;
    }

    /** The part of the query string that is not used by the API, i.e. the qualifiers of a purl. */
    private static String qualifiers(HttpServletRequest request) {
        String query = request.getQueryString();
        if (query == null || query.trim().isEmpty()) {
            return null;
        }
        List<String> retained = new ArrayList<>();
        for (String parameter : query.split("&")) {
            if (parameter.isEmpty()) {
                continue;
            }
            int position = parameter.indexOf('=');
            String name = position == -1 ? parameter : parameter.substring(0, position);
            if (!RESERVED.contains(decode(name))) {
                retained.add(decode(parameter));
            }
        }
        return retained.isEmpty() ? null : String.join("&", retained);
    }

    private static String decode(String value) {
        try {
            // "+" is a literal plus in a path and in a purl, not a space
            return URLDecoder.decode(value.replace("+", "%2B"), "UTF-8");
        } catch (UnsupportedEncodingException x) {
            // UTF-8 is always supported
            return value;
        }
    }

    /** Reads an integer parameter, using a default if it is missing or not a number. */
    public static int intParameter(HttpServletRequest request, String name, int defaultValue) {
        String value = request.getParameter(name);
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException x) {
            return defaultValue;
        }
    }

    /** Reads a boolean parameter. A parameter without a value (such as "?properties") counts as true. */
    public static boolean booleanParameter(HttpServletRequest request, String name, boolean defaultValue) {
        String value = request.getParameter(name);
        if (value == null) {
            return defaultValue;
        }
        return value.trim().isEmpty() || "true".equalsIgnoreCase(value.trim())
               || "yes".equalsIgnoreCase(value.trim()) || "1".equals(value.trim());
    }
}
