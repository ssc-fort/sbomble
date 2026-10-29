/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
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
 * <p>The license list itself is read from {@link #SPDX_LICENSES}, extracted from the SPDX list that
 * java-spdx-library bundles -- see <code>scripts/extract-spdx-licenses.py</code>. The spellings
 * registered in code take precedence over it: the list says what SPDX publishes, the table below says
 * what documents in the wild write instead.</p>
 *
 * @author jens dietrich
 */
public final class LicenseDictionary {

    /** The logger used while the license list is read. */
    private static final Logger LOGGER = LoggerFactory.getLogger(LicenseDictionary.class);

    /**
     * The resource holding the SPDX license list, one license per line: the id, whether SPDX marks the
     * id deprecated, the name SPDX gives it, and its seeAlso urls joined with '|'.
     */
    public static final String SPDX_LICENSES = "/masterdata/spdx-licenses.tsv";

    private static final Map<String,String> ALIASES = new LinkedHashMap<>();

    /** The licenses of the SPDX list, by the key of their id. */
    private static final Map<String,Listed> LISTED = new LinkedHashMap<>();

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
        // the deprecated bare ids -- GPL-2.0, AGPL-3.0 -- are not registered here: the license list
        // decides whether one says which license it means, see load()
        register("GPL-2.0-only", "GPLv2", "GNU General Public License v2.0 only",
                 "GNU General Public License, version 2");
        register("GPL-3.0-only", "GPLv3", "GNU General Public License v3.0 only");
        register("LGPL-2.1-only", "LGPLv2.1", "GNU Lesser General Public License v2.1 only");
        register("LGPL-3.0-only", "LGPLv3", "GNU Lesser General Public License v3.0 only");
        register("AGPL-3.0-only", "AGPLv3", "GNU Affero General Public License v3.0 only");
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
        // PSF-2.0 is not registered here: it is a license of its own on the SPDX list, "Python Software
        // Foundation License 2.0", and not a spelling of Python-2.0, which is "Python License 2.0"
        register("Python-2.0", "Python Software Foundation License", "PSF License");
        register("BSL-1.0", "Boost Software License 1.0");
        register("Artistic-2.0", "Artistic License 2.0");
        register("WTFPL", "Do What The F*ck You Want To Public License");
        register("NOASSERTION", "NOASSERTION", "NO ASSERTION");
        load();
    }

    private LicenseDictionary() {}

    /** One license of the SPDX list, as {@link #SPDX_LICENSES} states it. */
    private static final class Listed {

        private final String id;
        private final boolean deprecated;
        private final String name;

        private Listed(String id, boolean deprecated, String name) {
            this.id = id;
            this.deprecated = deprecated;
            this.name = name;
        }
    }

    /**
     * Reads the SPDX license list and registers every id on it that the table above does not already
     * spell differently.
     *
     * <p>A deprecated id is registered as the id that replaced it where the list says which that is, and
     * as itself where it does not. The list carries no replacement, but it does carry a name, and the
     * ids SPDX deprecated by splitting a license in two are named for the half they mean: GPL-2.0 is
     * "GNU General Public License v2.0 only", which is also the name of GPL-2.0-only, while GPL-2.0+ is
     * "... or later". So the replacement is the one license that is not deprecated and carries the same
     * name. A deprecated id for which there is no such license is deprecated for another reason --
     * renamed, like Nunit, or replaced by an expression, like wxWindows -- and is read as written, since
     * guessing between AGPL-3.0-only and AGPL-3.0-or-later is what this avoids. How many ids each case
     * covers is logged when the list is read.</p>
     */
    private static void load() {
        List<Listed> licenses = read();
        Map<String,List<String>> byName = new LinkedHashMap<>();
        for (Listed license : licenses) {
            LISTED.put(key(license.id), license);
            if (!license.deprecated) {
                byName.computeIfAbsent(license.name, name -> new ArrayList<>()).add(license.id);
            }
        }
        int replaced = 0;
        for (Listed license : licenses) {
            List<String> sameName = license.deprecated ? byName.get(license.name) : null;
            boolean resolved = sameName != null && sameName.size() == 1;
            if (resolved) {
                replaced++;
            }
            ALIASES.putIfAbsent(key(license.id), resolved ? sameName.get(0) : license.id);
        }
        LOGGER.info("{} licenses are on the SPDX list, {} of them deprecated and {} of those read as the "
                + "license that replaced them, from {}", new Object[] {Integer.valueOf(licenses.size()),
                Integer.valueOf((int) licenses.stream().filter(license -> license.deprecated).count()),
                Integer.valueOf(replaced), SPDX_LICENSES});
    }

    /** The lines of {@link #SPDX_LICENSES}, or an empty list if the resource cannot be read. */
    private static List<Listed> read() {
        List<Listed> licenses = new ArrayList<>();
        try (InputStream in = LicenseDictionary.class.getResourceAsStream(SPDX_LICENSES)) {
            if (in == null) {
                LOGGER.error("the resource {} does not exist, only the registered spellings of a license "
                        + "will be recognised", SPDX_LICENSES);
                return licenses;
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] columns = line.split("\t", -1);
                if (columns.length < 3) {
                    LOGGER.error("{} is not a license of the SPDX list and is ignored, see {}", line,
                            SPDX_LICENSES);
                    continue;
                }
                licenses.add(new Listed(columns[0], "true".equals(columns[1]), columns[2]));
            }
        } catch (IOException x) {
            LOGGER.error("the resource " + SPDX_LICENSES + " could not be read", x);
        }
        return licenses;
    }

    /** True if the name or id is an id of the SPDX license list, deprecated or not. */
    public static boolean isListed(String nameOrSpdxId) {
        return nameOrSpdxId != null && LISTED.containsKey(key(nameOrSpdxId));
    }

    /** True if the name or id is an id the SPDX license list marks as deprecated. */
    public static boolean isDeprecated(String nameOrSpdxId) {
        Listed listed = nameOrSpdxId == null ? null : LISTED.get(key(nameOrSpdxId));
        return listed != null && listed.deprecated;
    }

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

    /**
     * The dictionary, mapping normalised aliases to short names: the spellings registered here and the
     * ids of the SPDX license list, in one table, since {@link #shortName(String)} reads one.
     */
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
