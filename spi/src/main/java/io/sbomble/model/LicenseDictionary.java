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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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
 * <p>Two sources: the SPDX license list, read from {@link #SPDX_LICENSES}, and the table of spellings
 * below, which is what documents write instead of an id. The table wins where both answer.</p>
 *
 * <p>Beyond the lookup, two rules. A deprecated id is read as the license that replaced it, where the
 * list says which -- {@link #load()}. A <code>LicenseRef-</code>, which is how a document refers to a
 * license it defines itself, is read as a listed license where its name is one --
 * {@link #licenseNamedByReference(String)}. Neither rule goes through a spelling that names a family of
 * licenses rather than one -- {@link #guess(String, String...)}.</p>
 *
 * @author jens dietrich
 */
public final class LicenseDictionary {

    /** The logger used while the license list is read. */
    private static final Logger LOGGER = LoggerFactory.getLogger(LicenseDictionary.class);

    /**
     * The SPDX license list, one license per line: the id, whether SPDX marks it deprecated, the name
     * SPDX gives it, and its seeAlso urls joined with '|'.
     */
    public static final String SPDX_LICENSES = "/masterdata/spdx-licenses.tsv";

    private static final Map<String,String> ALIASES = new LinkedHashMap<>();

    /** The licenses of the SPDX list, by the key of their id. */
    private static final Map<String,Listed> LISTED = new LinkedHashMap<>();

    /** An SPDX id a name carries in parentheses, e.g. "... License (BSD-3-Clause)". */
    private static final Pattern PARENTHESISED = Pattern.compile("\\(([^()]+)\\)");

    /** The "v" that introduces a version number, which is not part of the version. */
    private static final Pattern VERSION_PREFIX = Pattern.compile("\\bv (?=\\d)|\\bv(?=\\d)");

    /**
     * A reference to a license a document defines, as the SPDX grammar writes one:
     * <code>license-ref = ["DocumentRef-"(idstring)":"]"LicenseRef-"(idstring)</code>.
     */
    private static final Pattern LICENSE_REF =
            Pattern.compile("(DocumentRef-[A-Za-z0-9.\\-]+:)?LicenseRef-(?<name>[A-Za-z0-9.\\-]+)");

    /** The keys of the spellings that do not name a license, see {@link #guess(String, String...)}. */
    private static final Set<String> GUESSES = new HashSet<>();

    static {
        register("MIT", "MIT License", "The MIT License", "MIT-License", "Expat");
        register("Apache-2.0", "Apache 2.0", "Apache License 2.0", "Apache License, Version 2.0",
                 "Apache License Version 2.0", "Apache Software License 2.0", "Apache Public License 2.0",
                 "ASL 2.0", "Apache2", "Apache 2");
        register("Apache-1.1", "Apache License 1.1", "Apache Software License, Version 1.1");
        register("BSD-2-Clause", "BSD 2-Clause License", "Simplified BSD License", "FreeBSD License",
                 "The 2-Clause BSD License");
        register("BSD-3-Clause", "BSD 3-Clause License", "New BSD License", "Modified BSD License",
                 "The 3-Clause BSD License");
        guess("BSD-3-Clause", "BSD License", "BSD");
        // the bare ids GPL-2.0, AGPL-3.0 and the like are left to the list, which says whether one
        // names a license or only a pair of them, see load()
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
        // PSF-2.0 is a license of its own on the list, "Python Software Foundation License 2.0", and not
        // a spelling of Python-2.0, "Python License 2.0". Neither spelling below says which it means
        guess("Python-2.0", "Python Software Foundation License", "PSF License");
        register("BSL-1.0", "Boost Software License 1.0");
        register("Artistic-2.0", "Artistic License 2.0");
        register("WTFPL", "Do What The F*ck You Want To Public License");
        register("NOASSERTION", "NOASSERTION", "NO ASSERTION");
        load();
    }

    private LicenseDictionary() {}

    /** One license of the SPDX list, as in {@link #SPDX_LICENSES}. */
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
     * Reads the SPDX license list and registers every id the table above does not already spell
     * differently.
     *
     * <p>A deprecated id is registered as the id that replaced it, or as itself where the list does not
     * say which that is. The list states no replacement, but it does state a name, and an id SPDX
     * deprecated by splitting a license in two is named for the half it means: GPL-2.0 is "GNU General
     * Public License v2.0 only", which is GPL-2.0-only's name as well. So the replacement is the one
     * license that is not deprecated and has the same name. The ids with no such license were
     * deprecated for other reasons -- renamed, like Nunit, or replaced by an expression, like
     * wxWindows -- and are read as written, rather than guessed at.</p>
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
        int deprecated = 0;
        int replaced = 0;
        for (Listed license : licenses) {
            List<String> sameName = license.deprecated ? byName.get(license.name) : null;
            boolean resolved = sameName != null && sameName.size() == 1;
            if (license.deprecated) {
                deprecated++;
            }
            if (resolved) {
                replaced++;
            }
            ALIASES.putIfAbsent(key(license.id), resolved ? sameName.get(0) : license.id);
        }
        LOGGER.info("{} licenses are on the SPDX list, {} of them deprecated and {} of those read as the "
                + "license that replaced them, from {}", new Object[] {Integer.valueOf(licenses.size()),
                Integer.valueOf(deprecated), Integer.valueOf(replaced), SPDX_LICENSES});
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
                    LOGGER.error("the line {} cannot be read as a license and is ignored, see {}", line,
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

    /**
     * True if the value is an id of the SPDX license list, deprecated or not. The id as the list spells
     * it, ignoring case only: a spelling that is read as a listed license is not itself an id, so
     * <code>MPL 1.1</code> is false where <code>MPL-1.1</code> is true.
     */
    public static boolean isListed(String spdxId) {
        return listed(spdxId) != null;
    }

    /** True if the value is an id the SPDX license list marks as deprecated, spelled as in {@link #isListed(String)}. */
    public static boolean isDeprecated(String spdxId) {
        Listed listed = listed(spdxId);
        return listed != null && listed.deprecated;
    }

    /** The listed license the value is the id of, or null if it is not one. */
    private static Listed listed(String spdxId) {
        if (spdxId == null) {
            return null;
        }
        Listed listed = LISTED.get(key(spdxId));
        return listed != null && listed.id.equalsIgnoreCase(normalise(spdxId)) ? listed : null;
    }

    private static void register(String shortName, String... aliases) {
        ALIASES.put(key(shortName), shortName);
        for (String alias : aliases) {
            ALIASES.put(key(alias), shortName);
        }
    }

    /**
     * Registers spellings that name a family of licenses rather than one, and are read as the one a
     * document usually means: "BSD License" becomes BSD-3-Clause, though BSD-2-Clause was equally
     * available. The reading is the best there is and is kept, but it is a guess.
     *
     * <p>A spelling that names one license is not a guess, however far it is from the id: "Expat" is
     * MIT and nothing else.</p>
     */
    private static void guess(String shortName, String... aliases) {
        register(shortName, aliases);
        for (String alias : aliases) {
            GUESSES.add(key(alias));
        }
    }

    /**
     * True if a name is read as a license it does not itself name, see {@link #guess(String, String...)}.
     * Private until something reports a guess rather than only declining to follow one.
     */
    private static boolean isGuess(String nameOrSpdxId) {
        return nameOrSpdxId != null && GUESSES.contains(key(nameOrSpdxId));
    }

    /**
     * Returns the short name (and therefore the id) used for a license name or SPDX id.
     *
     * <p>Four lookups are tried before a name is used as it is written, because tools write the name a
     * project gave its license rather than an SPDX id:</p>
     * <ol>
     * <li>the name itself, ignoring case, quotes, and the difference between the separators a version is
     *     written with (<code>Eclipse Public License v2.0</code>, <code>Eclipse Public License - v 2.0</code>
     *     and <code>EPL-2.0</code> are the same license);</li>
     * <li>an SPDX id the name carries in parentheses, which is how a long name says which license it is:
     *     <code>BSD 3-Clause "New" or "Revised" License (BSD-3-Clause)</code>. A spelling that names a
     *     family rather than a license is not read here -- <code>Weird Corp Community License (BSD)</code>
     *     is not BSD-3-Clause, see {@link #guess(String, String...)};</li>
     * <li>the name without a leading article -- <code>The BSD License</code> is the BSD License;</li>
     * <li>the name inside a <code>LicenseRef-</code>, see {@link #licenseNamedByReference(String)}.</li>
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
            String inside = parenthesised.group(1);
            if (isGuess(inside)) {
                continue;
            }
            String candidate = ALIASES.get(key(inside));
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
        String referenced = licenseNamedByReference(normalised);
        if (referenced != null) {
            return referenced;
        }
        return normalised;
    }

    /**
     * The license a <code>LicenseRef-</code> names, where it names one on the SPDX list.
     *
     * <p>Most references are what they look like: a license the document defines itself. But tools also
     * write one for a license that is on the list, putting the name inside the reference --
     * <code>LicenseRef-Apache-2.0</code>, <code>LicenseRef-Apache-License--Version-2.0</code>,
     * <code>LicenseRef-MIT-License</code>. That name is looked up like any other spelling, since
     * {@link #key(String)} does not distinguish the hyphens a reference is spelled with from spaces.</p>
     *
     * <p><code>LicenseRef-BSD</code> stays a reference: reading it as BSD-3-Clause would name a license
     * the document neither named nor defined.</p>
     *
     * @return the id of the license the reference names, or null where it names none
     */
    private static String licenseNamedByReference(String value) {
        Matcher reference = LICENSE_REF.matcher(value);
        if (!reference.matches()) {
            return null;
        }
        String name = reference.group("name");
        if (isGuess(name)) {
            return null;
        }
        String named = ALIASES.get(key(name));
        return named != null && LISTED.containsKey(key(named)) ? named : null;
    }

    /** True if the dictionary knows the name or id: the table in this class, or the SPDX license list. */
    public static boolean isKnown(String nameOrSpdxId) {
        return nameOrSpdxId != null && ALIASES.containsKey(key(nameOrSpdxId));
    }

    /**
     * The dictionary, mapping normalised spellings to short names: the table in this class and the ids
     * of the SPDX license list, together, since {@link #shortName(String)} reads one map.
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
