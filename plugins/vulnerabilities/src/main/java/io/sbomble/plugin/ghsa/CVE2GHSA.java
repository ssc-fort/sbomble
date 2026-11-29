/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.ghsa;

import io.sbomble.spi.ServiceUnavailableException;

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

/**
 * The association between CVE ids and GHSA advisory ids, read once from the CVE&rarr;GHSA index
 * {@value #INDEX_RESOURCE} on the classpath. This is the single place the two data providers in this plugin
 * share: {@link GHSAVulnerabilityDataProvider} uses the forward direction (the advisories that alias a CVE)
 * to answer a CVE query, and {@link io.sbomble.plugin.kev.KEVVulnerabilityDataProvider} uses the reverse direction (the CVEs a
 * GHSA advisory aliases) to answer a GHSA query against the KEV catalog.
 *
 * <p>The index file is produced by <code>build-or-refresh-ghsa.py</code> from the advisories' aliases: each
 * line is a CVE id and then the GHSA ids that alias it, tab-separated. Both directions are built from it and
 * held as indexes so either lookup is a map access.</p>
 *
 * <p>Ids are matched case-insensitively: CVE keys and GHSA keys are upper-cased on the way in and a lookup
 * upper-cases its argument the same way. The values are returned in the order the index lists them (the
 * index itself is written GHSA-sorted by {@code build-or-refresh-ghsa.py}), and the lists are unmodifiable.</p>
 *
 * @author jens dietrich
 */
public final class CVE2GHSA {

    /** The CVE&rarr;GHSA index on the classpath: a tab-separated file, a CVE then the GHSA ids that alias it. */
    public static final String INDEX_RESOURCE = "cve2ghsa.tsv";

    /** The prefix of a CVE id, e.g. <code>CVE-2021-44228</code>. */
    private static final String CVE_PREFIX = "CVE-";

    /** CVE id (upper case) to the GHSA ids that alias it, in index order. */
    private final Map<String, List<String>> cveToGhsa;

    /** GHSA id (upper case) to the CVE ids it aliases, in index order -- the reverse of {@link #cveToGhsa}. */
    private final Map<String, List<String>> ghsaToCve;

    private CVE2GHSA(Map<String, List<String>> cveToGhsa, Map<String, List<String>> ghsaToCve) {
        this.cveToGhsa = cveToGhsa;
        this.ghsaToCve = ghsaToCve;
    }

    /**
     * Reads the CVE&rarr;GHSA index from the classpath and builds both directions. Each line is a CVE id and
     * then the GHSA ids that alias it, tab-separated; a blank line, or a line with no GHSA id, is skipped.
     * An index resource that is not on the classpath yields an empty, usable instance (both lookups then
     * return nothing) rather than failing -- the caller decides whether a missing index is fatal.
     *
     * @param resources the class loader the index is resolved through
     * @throws ServiceUnavailableException if the index resource is present but cannot be read
     */
    public static CVE2GHSA load(ClassLoader resources) throws ServiceUnavailableException {
        Map<String, List<String>> forward = new LinkedHashMap<>();
        Map<String, List<String>> reverseMutable = new LinkedHashMap<>();
        try (InputStream in = resources.getResourceAsStream(INDEX_RESOURCE)) {
            if (in == null) {
                return new CVE2GHSA(Collections.unmodifiableMap(forward), Map.of());
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                String[] fields = line.split("\t");
                String cve = fields[0].trim();
                if (cve.isEmpty()) {
                    continue;
                }
                String cveKey = cve.toUpperCase(Locale.ROOT);
                List<String> ghsaIds = new ArrayList<>();
                for (int i = 1; i < fields.length; i++) {
                    String ghsaId = fields[i].trim();
                    if (!ghsaId.isEmpty()) {
                        ghsaIds.add(ghsaId);
                        reverseMutable.computeIfAbsent(ghsaId.toUpperCase(Locale.ROOT), key -> new ArrayList<>())
                                .add(cveKey);
                    }
                }
                if (!ghsaIds.isEmpty()) {
                    forward.put(cveKey, Collections.unmodifiableList(ghsaIds));
                }
            }
        } catch (IOException cannotRead) {
            throw new ServiceUnavailableException("the CVE->GHSA index " + INDEX_RESOURCE
                    + " could not be read", cannotRead);
        }
        Map<String, List<String>> reverse = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : reverseMutable.entrySet()) {
            reverse.put(entry.getKey(), Collections.unmodifiableList(entry.getValue()));
        }
        return new CVE2GHSA(Collections.unmodifiableMap(forward), Collections.unmodifiableMap(reverse));
    }

    /** Whether the index held no mapping at all (an empty or absent index resource). */
    public boolean isEmpty() {
        return cveToGhsa.isEmpty();
    }

    /** How many CVEs the index maps. */
    int cveCount() {
        return cveToGhsa.size();
    }

    /**
     * The GHSA advisory ids that alias a CVE, in index order, or an empty list where the CVE is not in the
     * index. The lookup is case-insensitive; a null or non-CVE id yields an empty list.
     */
    List<String> ghsaIdsForCve(String cveId) {
        if (cveId == null) {
            return List.of();
        }
        return cveToGhsa.getOrDefault(cveId.trim().toUpperCase(Locale.ROOT), List.of());
    }

    /**
     * The CVE ids a GHSA advisory aliases, in index order, or an empty list where the advisory is not in the
     * index. This is the reverse lookup, served from its own index. The lookup is case-insensitive; a null
     * or non-GHSA id yields an empty list.
     */
    public List<String> cveIdsForGhsa(String ghsaId) {
        if (ghsaId == null) {
            return List.of();
        }
        return ghsaToCve.getOrDefault(ghsaId.trim().toUpperCase(Locale.ROOT), List.of());
    }

    /**
     * Any one GHSA id the index names, for a cheap probe that the advisory copy was bundled (a jar need not
     * carry directory entries, so the presence of an advisory file is a stronger check than the directory).
     * Empty where the index is empty.
     */
    java.util.Optional<String> anyGhsaId() {
        for (List<String> ghsaIds : cveToGhsa.values()) {
            if (!ghsaIds.isEmpty()) {
                return java.util.Optional.of(ghsaIds.get(0));
            }
        }
        return java.util.Optional.empty();
    }
}
