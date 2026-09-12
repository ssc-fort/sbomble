/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A global dictionary that maps the various spellings of a license used in SBOMs to a single short name
 * that is then used as the license id, such as "MIT" or "Apache-2.0".
 *
 * <p>Short names follow the SPDX license list where a license is part of that list. Names that are not
 * known to the dictionary are normalised (trimmed, surrounding quotes removed) and used as-is, so that
 * unknown or proprietary licenses still get a stable, human readable id.</p>
 *
 * @author jens dietrich
 */
public final class LicenseDictionary {

    private static final Map<String,String> ALIASES = new LinkedHashMap<>();

    /** An SPDX id a name carries in parentheses, e.g. "... License (BSD-3-Clause)". */
    private static final Pattern PARENTHESISED = Pattern.compile("\\(([^()]+)\\)");

    /** The "v" that introduces a version number, which is not part of the version. */
    private static final Pattern VERSION_PREFIX = Pattern.compile("\\bv (?=\\d)|\\bv(?=\\d)");

    static {
        register("MIT", "MIT License", "The MIT License", "MIT-License", "Expat");
        register("Apache-2.0", "Apache 2.0", "Apache License 2.0", "Apache License, Version 2.0",
                 "Apache License Version 2.0", "Apache Software License 2.0", "Apache Public License 2.0",
                 "ASL 2.0", "Apache2", "Apache 2");
        register("Apache-1.1", "Apache License 1.1", "Apache Software License, Version 1.1");
        register("BSD-2-Clause", "BSD 2-Clause License", "Simplified BSD License", "FreeBSD License",
                 "The 2-Clause BSD License");
        register("BSD-3-Clause", "BSD 3-Clause License", "New BSD License", "Modified BSD License",
                 "The 3-Clause BSD License", "BSD License", "BSD");
        register("GPL-2.0-only", "GPL-2.0", "GPLv2", "GNU General Public License v2.0 only",
                 "GNU General Public License, version 2");
        register("GPL-3.0-only", "GPL-3.0", "GPLv3", "GNU General Public License v3.0 only");
        register("LGPL-2.1-only", "LGPL-2.1", "LGPLv2.1", "GNU Lesser General Public License v2.1 only");
        register("LGPL-3.0-only", "LGPL-3.0", "LGPLv3", "GNU Lesser General Public License v3.0 only");
        register("AGPL-3.0-only", "AGPL-3.0", "AGPLv3", "GNU Affero General Public License v3.0 only");
        register("EPL-1.0", "Eclipse Public License 1.0", "Eclipse Public License - v 1.0");
        register("EPL-2.0", "Eclipse Public License 2.0", "Eclipse Public License - v 2.0");
        register("MPL-2.0", "Mozilla Public License 2.0", "Mozilla Public License, Version 2.0", "MPL 2.0");
        register("CDDL-1.0", "Common Development and Distribution License 1.0", "CDDL 1.0");
        register("CDDL-1.1", "Common Development and Distribution License 1.1", "CDDL 1.1");
        register("ISC", "ISC License");
        register("Unlicense", "The Unlicense");
        register("Zlib", "zlib License", "zlib/libpng License");
        register("CC0-1.0", "Creative Commons Zero v1.0 Universal", "CC0");
        register("CC-BY-4.0", "Creative Commons Attribution 4.0 International");
        register("Python-2.0", "Python Software Foundation License", "PSF License", "PSF-2.0");
        register("BSL-1.0", "Boost Software License 1.0");
        register("Artistic-2.0", "Artistic License 2.0");
        register("WTFPL", "Do What The F*ck You Want To Public License");
        register("NOASSERTION", "NOASSERTION", "NO ASSERTION");
    }

    private LicenseDictionary() {}

    private static void register(String shortName, String... aliases) {
        ALIASES.put(key(shortName), shortName);
        for (String alias : aliases) {
            ALIASES.put(key(alias), shortName);
        }
    }

    /**
     * Returns the short name (and therefore the id) used for a license name or SPDX id.
     *
     * <p>The dictionary is consulted three times before a name is used as it is written, because tools
     * write the name a project gave its license rather than an SPDX id:</p>
     * <ol>
     * <li>the name itself, ignoring case, quotes, and the difference between the separators a version is
     *     written with (<code>Eclipse Public License v2.0</code>, <code>Eclipse Public License - v 2.0</code>
     *     and <code>EPL-2.0</code> are the same license);</li>
     * <li>an SPDX id the name carries in parentheses, which is how a long name says which license it is:
     *     <code>BSD 3-Clause "New" or "Revised" License (BSD-3-Clause)</code>;</li>
     * <li>the name without a leading article -- <code>The BSD License</code> is the BSD License.</li>
     * </ol>
     */
    public static String shortName(String nameOrSpdxId) {
        if (nameOrSpdxId == null) {
            return null;
        }
        String normalised = normalise(nameOrSpdxId);
        if (normalised.isEmpty()) {
            return null;
        }
        String known = ALIASES.get(key(normalised));
        if (known != null) {
            return known;
        }
        Matcher parenthesised = PARENTHESISED.matcher(normalised);
        while (parenthesised.find()) {
            String candidate = ALIASES.get(key(parenthesised.group(1)));
            if (candidate != null) {
                return candidate;
            }
        }
        if (normalised.regionMatches(true, 0, "The ", 0, 4)) {
            String withoutArticle = ALIASES.get(key(normalised.substring(4)));
            if (withoutArticle != null) {
                return withoutArticle;
            }
        }
        return normalised;
    }

    /** True if the short name is part of the built-in dictionary. */
    public static boolean isKnown(String nameOrSpdxId) {
        return nameOrSpdxId != null && ALIASES.containsKey(key(nameOrSpdxId));
    }

    /** The built-in dictionary, mapping normalised aliases to short names. */
    public static Map<String,String> aliases() {
        return Collections.unmodifiableMap(ALIASES);
    }

    /**
     * A value without the quotes or the parentheses that enclose all of it, e.g. the <code>(MIT)</code> a
     * CycloneDX document writes an expression as. Parentheses that group a part of the value are kept:
     * <code>(MIT OR Apache-2.0) AND ISC</code> is returned unchanged.
     */
    public static String unwrap(String value) {
        if (value == null) {
            return "";
        }
        String result = value.trim();
        while (result.length() > 1 && (encloses(result, '(', ')') || encloses(result, '"', '"'))) {
            result = result.substring(1, result.length() - 1).trim();
        }
        return result;
    }

    /** True if the first and the last character are a pair that encloses everything between them. */
    private static boolean encloses(String value, char open, char close) {
        if (value.charAt(0) != open || value.charAt(value.length() - 1) != close) {
            return false;
        }
        if (open == close) {
            return true;
        }
        int depth = 0;
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            if (character == open) {
                depth++;
            } else if (character == close && --depth == 0 && i < value.length() - 1) {
                // the opening parenthesis is closed before the end, so it encloses a part of the value
                return false;
            }
        }
        return depth == 0;
    }

    private static String normalise(String value) {
        return unwrap(value);
    }

    /**
     * The key a license is looked up under: its name in lower case, with everything that only separates
     * the words of a name reduced to a single space, and with the "v" of a version dropped. This is what
     * makes <code>Apache-2.0</code>, <code>Apache 2.0</code> and <code>Apache, Version 2.0</code> the same
     * key, and <code>EPL-2.0</code> the same as <code>EPL v2.0</code>.
     */
    private static String key(String value) {
        String key = normalise(value).toLowerCase(Locale.ROOT).replaceAll("[\\s,._-]+", " ").trim();
        return VERSION_PREFIX.matcher(key).replaceAll("");
    }
}
