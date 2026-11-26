/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.reproduciblecentral;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * The Maven coordinates of a <a href="https://github.com/package-url/purl-spec">package url</a> of type
 * <code>maven</code>: <code>pkg:maven/&lt;groupId&gt;/&lt;artifactId&gt;@&lt;version&gt;</code>.
 *
 * <p>Only what the index is keyed by is extracted. Qualifiers (<code>?type=...&amp;classifier=...</code>) and a
 * subpath (<code>#...</code>) are ignored: Reproducible Central judges a release artifact as a whole, and this plugin
 * reports on its main file. The namespace, name and version are percent-decoded (a <code>+</code> is kept, it is
 * not a space in a purl).</p>
 *
 * @param groupId    the namespace
 * @param artifactId the name
 * @param version    the version
 * @author jens dietrich
 */
public record MavenPurl(String groupId, String artifactId, String version) {

    /** The purl scheme, matched case-insensitively. */
    static final String SCHEME = "pkg:";

    /** The purl type this plugin answers for, matched case-insensitively. */
    static final String MAVEN = "maven";

    /** Why a purl could not be read as Maven coordinates; the message is reported to the user. */
    public static final class NotAMavenPurlException extends Exception {
        private static final long serialVersionUID = 1L;

        NotAMavenPurlException(String message) {
            super(message);
        }
    }

    /**
     * Reads the Maven coordinates of a purl.
     *
     * @param purl a package url
     * @return its coordinates
     * @throws NotAMavenPurlException if it is not a purl, not of type maven, or lacks a group id, artifact id or
     *         version -- the message says which
     */
    public static MavenPurl parse(String purl) throws NotAMavenPurlException {
        String rest = purl.trim();
        if (!rest.regionMatches(true, 0, SCHEME, 0, SCHEME.length())) {
            throw new NotAMavenPurlException("not a package url (purl), which start with '" + SCHEME + "'");
        }
        rest = rest.substring(SCHEME.length());
        while (rest.startsWith("/")) {
            rest = rest.substring(1); // the spec tolerates pkg://type/...
        }

        // drop the subpath, then the qualifiers
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            rest = rest.substring(0, hash);
        }
        int question = rest.indexOf('?');
        if (question >= 0) {
            rest = rest.substring(0, question);
        }

        int slash = rest.indexOf('/');
        String type = (slash < 0 ? rest : rest.substring(0, slash)).toLowerCase(Locale.ROOT);
        if (!MAVEN.equals(type)) {
            throw new NotAMavenPurlException("not a maven package url: Reproducible Central only covers artifacts "
                    + "published on Maven Central (purl type 'maven'), this purl is of type '" + type + "'");
        }
        rest = slash < 0 ? "" : rest.substring(slash + 1);

        // the version follows the last '@' (an '@' elsewhere would have to be percent-encoded)
        int at = rest.lastIndexOf('@');
        String version = at < 0 ? "" : decode(rest.substring(at + 1));
        String path = at < 0 ? rest : rest.substring(0, at);
        while (path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }

        int lastSlash = path.lastIndexOf('/');
        String groupId = lastSlash < 0 ? "" : decode(path.substring(0, lastSlash));
        String artifactId = decode(path.substring(lastSlash + 1));

        if (groupId.isBlank()) {
            throw new NotAMavenPurlException("the maven package url has no namespace (group id)");
        }
        if (artifactId.isBlank()) {
            throw new NotAMavenPurlException("the maven package url has no name (artifact id)");
        }
        if (version.isBlank()) {
            throw new NotAMavenPurlException("the maven package url has no version: Reproducible Central "
                    + "rebuilds individual releases, so a version is needed to look one up");
        }
        return new MavenPurl(groupId.trim(), artifactId.trim(), version.trim());
    }

    /** The coordinates as the index keys them: <code>groupId:artifactId:version</code>. */
    public String key() {
        return groupId + ":" + artifactId + ":" + version;
    }

    /** Percent-decodes a purl component as UTF-8. Unlike URLDecoder, a '+' is left as it is. */
    static String decode(String component) {
        if (component.indexOf('%') < 0) {
            return component;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int i = 0;
        while (i < component.length()) {
            char c = component.charAt(i);
            if (c == '%' && i + 2 < component.length()
                    && Character.digit(component.charAt(i + 1), 16) >= 0
                    && Character.digit(component.charAt(i + 2), 16) >= 0) {
                bytes.write(Integer.parseInt(component.substring(i + 1, i + 3), 16));
                i += 3;
            } else {
                // copy the character (a whole code point, so surrogate pairs survive) as UTF-8
                int codePoint = component.codePointAt(i);
                byte[] encoded = new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8);
                bytes.write(encoded, 0, encoded.length);
                i += Character.charCount(codePoint);
            }
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }
}
