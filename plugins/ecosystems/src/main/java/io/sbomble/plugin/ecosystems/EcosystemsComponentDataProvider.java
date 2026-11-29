/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.ecosystems;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Context;
import io.sbomble.spi.ServiceUnavailableException;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * A component data provider that enriches a component with metadata from ecosyste.ms.
 *
 * <p>The id a {@link ComponentDataProvider} is asked about is a purl or a CPE. This provider looks it up
 * in the ecosyste.ms packages API (<a href="https://packages.ecosyste.ms">packages.ecosyste.ms</a>),
 * which indexes packages across many registries and is addressed by purl. A purl is looked up by its
 * package coordinates; an id that is a repository URL is looked up by that repository instead; anything
 * else -- a CPE, for instance, which ecosyste.ms does not index -- is reported as unmatched rather than
 * refused, the same way a license the spdx plugin does not know is reported.</p>
 *
 * <p>A query is answered from a <em>local cache first</em>, and only then from the API. The cache is the
 * SQLite database of critical packages published by
 * <a href="https://github.com/ecosyste-ms/critical">ecosyste-ms/critical</a>, bundled in this plugin's
 * jar and read from the classpath with the Xerial JDBC driver (see {@link #init(Context)}). A purl found
 * there is answered without touching the network; a purl that is not -- most packages are not "critical"
 * -- falls through to the API. If the database is not bundled, every query goes to the API. Both paths
 * put the same kinds of property under the same names, so an answer reads the same whichever it is.</p>
 *
 * <p>Answers the API gives are held in an in-memory cache, the {@link #apiCache}, so a component asked
 * about more than once is fetched once: at most {@link #CACHE_MAX_SIZE} answers, each for
 * {@link #CACHE_TTL}. The local-cache hits are not cached there (they are already fast) and neither are
 * {@link #API_ERROR} answers (a transient failure should not be pinned).</p>
 *
 * <p>Every answer begins with meta properties that say where it came from: {@link #META_SOURCE} is
 * {@link #SOURCE_API} or {@link #SOURCE_LOCAL}, beside it either {@link #META_SOURCE_API} (the API query
 * URL) and {@link #META_SOURCE_API_POOL} (which ecosyste.ms pool the request used) or
 * {@link #META_SOURCE_CDB} (the cache's build record), and {@link #META_SOURCE_CACHED}, true only when
 * the answer was served from the in-memory cache.</p>
 *
 * <p>What comes back from the ecosyste.ms API is passed through as it is, save for a blacklist: the whole
 * record is read, the {@link #IGNORED_KEYS} are filtered out of it, and the rest is answered with under
 * the names ecosyste.ms gives them. So the metrics a reader wants -- stars, forks, issues and watchers
 * under <code>repo_metadata</code>, the download and dependent counts, the maintainers -- are all there;
 * only bulk that would dominate an answer (a repository's full list of git tags, its OpenSSF scorecard)
 * is dropped. One field is adjusted rather than passed through: see {@link #applyMaintainersRule(Map)}.</p>
 *
 * <p>Four shapes of API answer:</p>
 * <ul>
 *   <li>the package record, filtered of the blacklist, where the lookup matched exactly one;</li>
 *   <li>a {@link #NOTE} and the {@link #CANDIDATES} it could be, where the lookup matched several (a
 *       repository that publishes a package to more than one registry, say);</li>
 *   <li>a {@link #STATUS} of {@link #UNMATCHED}, where ecosyste.ms has nothing for the id;</li>
 *   <li>an {@link #API_ERROR}, where the lookup request itself failed -- the API answered with an error
 *       status, or could not be reached. The failure is reported as data rather than thrown, so the
 *       component still carries something that says what went wrong.</li>
 * </ul>
 *
 * <p>Where the purl carries a version (<code>pkg:npm/base62@3.0.0</code>) and the lookup matched one
 * package, the details of that version -- when it was published, its integrity hash, its licence -- are
 * fetched as well and added under {@link #VERSION}. That is a best effort: if the version cannot be
 * fetched, the package is still answered, without it.</p>
 *
 * <p>This provider starts on the free, unauthenticated API tier. An <code>apiKey</code> and a
 * <code>baseUrl</code> can be configured later through the server's settings, see {@link #init(Context)};
 * nothing else has to change to adopt a key.</p>
 *
 * <p>It can join the ecosyste.ms <em>polite pool</em> by identifying the caller with an email address.
 * Set the system property <code>-D{@value #POLITE_POOL_PROPERTY}=you@example.com</code> and the plugin
 * appends it to every request as a <code>mailto</code> parameter; whether it is in use is logged at INFO
 * on startup, and the full request URLs at DEBUG. See
 * <a href="https://ecosyste.ms/api">https://ecosyste.ms/api</a>.</p>
 *
 * @author jens dietrich
 */
public class EcosystemsComponentDataProvider implements ComponentDataProvider {

    private Logger LOG = null;

    /** The default ecosyste.ms packages API, used when no <code>baseUrl</code> is configured. */
    static final String DEFAULT_BASE_URL = "https://packages.ecosyste.ms/api/v1";

    /** The setting that overrides {@link #DEFAULT_BASE_URL}, e.g. to point at a self-hosted instance. */
    static final String SETTING_BASE_URL = "baseUrl";

    /** The setting that carries an API key, empty on the free tier. See {@link #init(Context)}. */
    static final String SETTING_API_KEY = "apiKey";

    /** The key that says an id matched no package, see {@link #UNMATCHED}. */
    public static final String STATUS = "status";

    /** What {@link #STATUS} says where ecosyste.ms has no package for the id. */
    public static final String UNMATCHED = "could not be matched to a package known to ecosyste.ms";

    /** The key the packages an ambiguous lookup could mean are returned under. */
    public static final String CANDIDATES = "candidates";

    /** The key the explanation of an ambiguous answer is returned under, and the first entry of it. */
    public static final String NOTE = "note";

    /** The key the details of the version named by the purl are returned under, when there is one. */
    public static final String VERSION = "version";

    /** The first meta property of every answer: where it came from, {@link #SOURCE_API} or {@link #SOURCE_LOCAL}. */
    public static final String META_SOURCE = "sbomble.source";

    /** The value of {@link #META_SOURCE} where the answer came from the ecosyste.ms API. */
    public static final String SOURCE_API = "API";

    /** The value of {@link #META_SOURCE} where the answer came from the local critical-packages database. */
    public static final String SOURCE_LOCAL = "LOCAL CRITICAL DB";

    /** Beside {@link #META_SOURCE} when it is {@link #SOURCE_API}: the full API query URL that was called. */
    public static final String META_SOURCE_API = "sbomble.source.api";

    /**
     * Beside {@link #META_SOURCE} when it is {@link #SOURCE_LOCAL}: the build record of the cache (the
     * row of its <code>build_info</code> table), as sub-properties.
     */
    public static final String META_SOURCE_CDB = "sbomble.source.cdb";

    /**
     * A boolean meta property on every answer: true only when the answer was served from the in-memory
     * cache of API responses, false otherwise (a fresh API answer, a local-cache hit, or an api-error).
     */
    public static final String META_SOURCE_CACHED = "sbomble.source.cached";

    /**
     * On an API answer, which ecosyste.ms pool the request used: {@link #POOL_API_KEY} if an API key is
     * configured, else {@link #POOL_POLITE} if the polite-pool email is set, else {@link #POOL_PUBLIC}.
     * Not set on a local-cache answer, which makes no request.
     */
    public static final String META_SOURCE_API_POOL = "sbomble.source.api.pool";

    /** {@link #META_SOURCE_API_POOL} value where an API key authenticated the request (not yet supported). */
    public static final String POOL_API_KEY = "API_KEY";

    /** {@link #META_SOURCE_API_POOL} value where the request identified itself on the polite pool. */
    public static final String POOL_POLITE = "POLITE_POOL";

    /** {@link #META_SOURCE_API_POOL} value where the request used the shared public pool (no key, no email). */
    public static final String POOL_PUBLIC = "PUBLIC_POOL";

    /** The critical-packages database, read from the classpath. Bundled by fetch-data.py; see {@link #init(Context)}. */
    static final String DB_RESOURCE = "critical-packages.db";

    /** The most answers the in-memory cache of API responses holds; the least recently used are evicted. */
    static final long CACHE_MAX_SIZE = 1_000L;

    /** How long an answer stays in the in-memory cache of API responses before it is fetched again. */
    static final Duration CACHE_TTL = Duration.ofHours(24);

    /**
     * The pseudo-property that carries a failed lookup. Present only when the API request failed; its
     * value is a record of the {@code statusCode} the API answered with (absent when the API could not be
     * reached at all) and the {@code message}, which is the error text the API returned, or why the
     * request could not be made.
     */
    public static final String API_ERROR = "api-error";

    /** How much of an error body is kept in an {@link #API_ERROR}; the rest is of no use to a reader. */
    private static final int MAX_ERROR_TEXT = 1000;

    /**
     * The system property that, when set, puts requests on the ecosyste.ms <em>polite pool</em>: a shared
     * rate-limit pool for callers who identify themselves. Set it on the command line, e.g.
     * <code>-Decosyste.ms.politepool.email=you@example.com</code>; the plugin reads it with
     * {@link System#getProperty(String)}. See <a href="https://ecosyste.ms/api">https://ecosyste.ms/api</a>.
     */
    static final String POLITE_POOL_PROPERTY = "ecosyste.ms.politepool.email";

    /** The query parameter ecosyste.ms reads the polite-pool email from, see {@link #POLITE_POOL_PROPERTY}. */
    static final String MAILTO_PARAM = "mailto";

    /** The JDBC url that opens {@link #DB_RESOURCE} from the classpath, read-only, via the Xerial driver. */
    private static final String DB_URL = "jdbc:sqlite::resource:" + DB_RESOURCE;

    /**
     * The columns read for a package: the <code>packages</code> row and, left-joined, its
     * <code>repo_metadata</code>. The join is a LEFT join so a package with no repository is still found.
     * The two lookups differ only in the column matched, see {@link #SELECT_BY_PURL} and
     * {@link #SELECT_BY_REPOSITORY}.
     */
    private static final String SELECT_COLUMNS =
            "SELECT p.id, p.ecosystem, p.name, p.purl, p.namespace, p.description, p.homepage, "
            + "p.repository_url, p.licenses, p.normalized_licenses, p.latest_version, p.versions_count, "
            + "p.downloads, p.downloads_period, p.dependent_packages_count, p.dependent_repos_count, "
            + "p.first_release_at, p.latest_release_at, p.last_synced_at, p.keywords, "
            + "r.owner, r.repo_name, r.full_name, r.host, r.language, r.stargazers_count, r.forks_count, "
            + "r.open_issues_count, r.archived, r.fork "
            + "FROM packages p LEFT JOIN repo_metadata r ON r.package_id = p.id ";

    /** Finds a package by its purl (the critical-packages purl has no version). */
    private static final String SELECT_BY_PURL = SELECT_COLUMNS + "WHERE p.purl = ?";

    /** Finds a package by its repository url, for an id that is a repository rather than a purl. */
    private static final String SELECT_BY_REPOSITORY = SELECT_COLUMNS + "WHERE p.repository_url = ?";

    /** The advisories attached to a package, read after the package is found. */
    private static final String SELECT_ADVISORIES =
            "SELECT uuid, url, title, severity, published_at, cvss_score FROM advisories "
            + "WHERE package_id = ? ORDER BY published_at DESC";

    /** The one row of the cache's build record, reported under {@link #META_SOURCE_CDB}. */
    private static final String SELECT_BUILD_INFO =
            "SELECT built_at, package_count, version_count, advisory_count FROM build_info LIMIT 1";

    private static final ObjectMapper JSON = new ObjectMapper();

    /** How a parsed ecosyste.ms record is held while it is filtered: an ordered map, nesting preserved. */
    private static final TypeReference<LinkedHashMap<String, Object>> RECORD =
            new TypeReference<>() {};

    /**
     * The keys dropped from an ecosyste.ms record before it is answered with. Everything else is passed
     * through as ecosyste.ms returns it -- the record is not reduced to a chosen few fields.
     *
     * <p>Entries are dot-paths, so a key nested in an object is named by the path to it. What is dropped
     * here is bulk that does not help a reader of a component and would dominate the size of an answer:
     * the full list of a repository's git tags, and the OpenSSF scorecard with its checks. The metrics a
     * reader does want -- stars, forks, issues, watchers under <code>repo_metadata</code> -- are kept.</p>
     *
     * <p>To drop another key, add its path here; nothing else changes.</p>
     */
    static final Set<String> IGNORED_KEYS = Set.of(
            "repo_metadata.tags",
            "repo_metadata.scorecard");

    /** The field a package record carries its source repository's metrics in. */
    private static final String REPO_METADATA = "repo_metadata";

    /**
     * The repository metrics copied up from {@link #REPO_METADATA} to the top level of the answer. The
     * stars, forks, open issues and watchers of a component are in <code>repo_metadata</code>, nested; a
     * reader -- and a UI that lists flat properties -- wants them beside the package fields. They are
     * copied, not moved: the values stay in <code>repo_metadata</code> too.
     */
    static final List<String> PROMOTED_REPO_METRICS = List.of(
            "stargazers_count", "forks_count", "open_issues_count", "subscribers_count");

    /** The field a package record names its registry ecosystem in, e.g. <code>maven</code>, <code>npm</code>. */
    private static final String ECOSYSTEM_FIELD = "ecosystem";

    /** The field a package record lists its maintainers in. See {@link #MAINTAINERS_WITHOUT_ACCOUNTS}. */
    private static final String MAINTAINERS_FIELD = "maintainers";

    /** What {@link #MAINTAINERS_FIELD} is set to where the ecosystem has no maintainers to report. */
    static final String MAINTAINERS_NOT_APPLICABLE = "n/a";

    /** The key an explanation of a <code>n/a</code> maintainers field is added under, beside it. */
    static final String MAINTAINERS_NOTE = "maintainers.note";

    /**
     * The ecosystems that do not have maintainer accounts, by the name ecosyste.ms gives each, mapped to
     * why. A package of one of these registries is identified by coordinates or by its source repository
     * rather than by named publisher accounts, so ecosyste.ms records no maintainers for it -- the
     * <code>maintainers</code> field comes back empty. For these, the field is set to
     * {@link #MAINTAINERS_NOT_APPLICABLE} and the reason is added under {@link #MAINTAINERS_NOTE}, so an
     * empty list is not mistaken for "not yet looked up".
     *
     * <p>Only <code>maven</code> is confirmed against the live API; the others are included because their
     * registries work the same way. The rule is applied only when the maintainers field is actually empty,
     * so a registry that turns out to report maintainers is never overridden -- an entry here that proves
     * wrong is inert, not incorrect. Add or remove entries as the ecosystems are checked.</p>
     */
    static final Map<String, String> MAINTAINERS_WITHOUT_ACCOUNTS = Map.of(
            "maven", "Maven Central identifies packages by group and artifact coordinates and by GPG "
                    + "signatures, not by named maintainer accounts, so ecosyste.ms records no maintainers "
                    + "for Maven packages. See https://ecosyste.ms/api.",
            "go", "Go modules are identified by their source repository rather than by a package registry "
                    + "with maintainer accounts, so ecosyste.ms records no maintainers for them. See "
                    + "https://ecosyste.ms/api.",
            "actions", "A GitHub Action is published from its source repository and has no separate "
                    + "registry maintainer account, so ecosyste.ms records no maintainers for it. See "
                    + "https://ecosyste.ms/api.");

    /** The base URL of the packages API, without a trailing slash. Resolved in {@link #init(Context)}. */
    private String baseUrl = DEFAULT_BASE_URL;

    /** An API key, or null on the free tier. Resolved in {@link #init(Context)}. */
    private String apiKey = null;

    /** The polite-pool email, or null if {@link #POLITE_POOL_PROPERTY} is not set. See {@link #init(Context)}. */
    private String politePoolEmail = null;

    /** The HTTP client, built once in {@link #init(Context)} and reused for every lookup. */
    private HttpClient http = null;

    /**
     * The open connection to the local critical-packages cache, or null when there is no cache (the
     * database is not on the classpath, or it could not be opened). When null, every query goes to the
     * API. One connection, reused and synchronised on, see {@link #queryLocal(Connection, String)}.
     */
    private Connection db = null;

    /** The cache's build record, read once in {@link #init(Context)}, reported under {@link #META_SOURCE_CDB}. */
    private Map<String, Object> buildInfo = Map.of();

    /**
     * An in-memory cache of the answers the API gave, keyed by the component id. It holds at most
     * {@link #CACHE_MAX_SIZE} answers for {@link #CACHE_TTL} each, so a component asked about repeatedly
     * is fetched once. It caches only successful API answers -- not the local-cache hits, which are
     * already fast, and not {@link #API_ERROR} answers, which would pin a transient failure.
     */
    final Cache<String, Map<String, Object>> apiCache = CacheBuilder.newBuilder()
            .maximumSize(CACHE_MAX_SIZE)
            .expireAfterWrite(CACHE_TTL)
            .build();

    @Override
    public void init(Context context) throws ServiceUnavailableException {
        ComponentDataProvider.super.init(context);
        LOG = getLogger(ComponentDataProvider.class);

        this.baseUrl = context.setting(SETTING_BASE_URL)
                .map(String::trim)
                .filter(url -> !url.isEmpty())
                .map(url -> url.endsWith("/") ? url.substring(0, url.length() - 1) : url)
                .orElse(DEFAULT_BASE_URL);
        this.apiKey = context.setting(SETTING_API_KEY)
                .map(String::trim)
                .filter(key -> !key.isEmpty())
                .orElse(null);
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        // the polite pool is opt-in through a JVM system property, not a server setting: it is read with
        // System.getProperty so it can be set with -Decosyste.ms.politepool.email=... on the command line
        String politePool = System.getProperty(POLITE_POOL_PROPERTY);
        this.politePoolEmail = politePool == null || politePool.trim().isEmpty() ? null : politePool.trim();
        if (politePoolEmail == null) {
            LOG.warn("not using the ecosyste.ms polite pool: the system property {} is not set, so "
                    + "requests go to the shared public pool, which is rate limited more tightly than the "
                    + "polite pool. Set -D{}=you@example.com to identify yourself and use the more generous "
                    + "polite pool -- see https://ecosyste.ms/api", POLITE_POOL_PROPERTY, POLITE_POOL_PROPERTY);
        } else {
            LOG.info("using the ecosyste.ms polite pool with the email {} (from the system property {})",
                    politePoolEmail, POLITE_POOL_PROPERTY);
        }

        openLocalCache();

        LOG.info("ecosyste.ms component data provider initialised, using {}{}, local cache {}", baseUrl,
                apiKey == null ? " on the free tier (no api key)" : " with an api key",
                db == null ? "disabled" : "enabled");
    }

    /**
     * Opens the local critical-packages cache, if it is on the classpath. A missing database is not an
     * error -- the plugin then answers every query from the API -- and neither is one that cannot be
     * opened: it is logged and the cache is left disabled. When it opens, its build record is read once.
     */
    private void openLocalCache() {
        if (getClass().getClassLoader().getResource(DB_RESOURCE) == null) {
            LOG.info("no {} on the classpath: the local cache is off, every query goes to the API. Run "
                    + "fetch-data.py and rebuild to enable it.", DB_RESOURCE);
            return;
        }
        try {
            // register the Xerial driver explicitly: in a plugin classloader DriverManager may not find
            // it by itself
            Class.forName("org.sqlite.JDBC");
            this.db = DriverManager.getConnection(DB_URL);
            this.buildInfo = readBuildInfo(db);
            LOG.info("local critical-packages cache enabled, built at {}",
                    buildInfo.getOrDefault("built_at", "unknown"));
        } catch (ClassNotFoundException | SQLException | RuntimeException cannotOpen) {
            LOG.warn("could not open the local critical-packages cache, answering every query from the "
                    + "API instead", cannotOpen);
            this.db = null;
            this.buildInfo = Map.of();
        }
    }

    @Override
    public void close() {
        if (db != null) {
            try {
                db.close();
            } catch (SQLException ignored) {
                // closing the read-only cache on shutdown, nothing depends on it succeeding
            }
        }
    }

    @Override
    public void available() throws ServiceUnavailableException {
        // nothing to check up front: the API is reached per request, and a request that fails is reported
        // from data(). available() only guards against being used before init.
        if (http == null) {
            throw new ServiceUnavailableException("this service has not been initialised");
        }
    }

    @Override
    public String id() {
        // a short id so a setting reads as sbomble.service.ecosystems.apiKey, not the class name
        return "ecosystems";
    }

    @Override
    public String name() {
        return "Component metadata from ecosyste.ms";
    }

    @Override
    public String about() {
        return "Component metadata sourced from the ecosyste.ms packages API: https://packages.ecosyste.ms";
    }

    /**
     * What is known about a component: the local cache first, then the API.
     *
     * @param componentId a purl, a repository URL, or an id neither indexes (e.g. a CPE)
     * @throws IllegalArgumentException if no id was given at all
     * @throws ServiceUnavailableException if the service was never initialised, or the local cache query
     *         failed. A failure of the API <em>request</em> is not thrown: it is reported in the answer
     *         under {@link #API_ERROR}.
     */
    @Override
    public Map<String, Object> data(String componentId) throws ServiceUnavailableException {
        available();
        if (componentId == null || componentId.trim().isEmpty()) {
            throw new IllegalArgumentException("the id of a component must not be empty");
        }
        String id = componentId.trim();
        LOG.info("requesting metadata for: {}", id);

        // the local critical-packages cache first: a hit is answered without touching the network
        Map<String, Object> local = localLookup(id);
        if (local != null) {
            LOG.debug("{} found in the local critical-packages cache", id);
            return withLocalMeta(local);
        }

        // the in-memory cache of API answers next: a component asked about again is not fetched again
        Map<String, Object> cached = apiCache.getIfPresent(id);
        if (cached != null) {
            LOG.debug("{} served from the in-memory API cache", id);
            // a copy, so the flag flips to true for this serving without mutating the stored entry
            Map<String, Object> served = new LinkedHashMap<>(cached);
            served.put(META_SOURCE_CACHED, Boolean.TRUE);
            return served;
        }

        // then the API
        String lookupUrl = lookupUrl(id);
        if (lookupUrl == null) {
            // not something the packages API can be asked about -- say so rather than stay silent
            LOG.debug("{} is not a purl or a repository url, ecosyste.ms is not asked", id);
            return cache(id, withApiMeta(unmatched(), null));
        }

        List<JsonNode> packages;
        try {
            packages = asList(get(lookupUrl));
        } catch (ApiException failed) {
            // the lookup request failed -- report it as data rather than losing the component's answer.
            // Not cached: a transient failure should not be pinned for the lifetime of a cache entry.
            LOG.warn("ecosyste.ms lookup failed for {}: {}", id, failed.getMessage());
            return withApiMeta(apiError(failed.statusCode, failed.getMessage()), lookupUrl);
        }
        Map<String, Object> answer = answer(packages);
        // enrich the one-package answer with the named version, where the purl named one
        if (packages.size() == 1) {
            String version = purlVersion(id);
            if (version != null) {
                Map<String, Object> versionData = fetchVersion(packages.get(0), version);
                if (versionData != null) {
                    answer.put(VERSION, versionData);
                }
            }
        }
        return cache(id, withApiMeta(answer, lookupUrl));
    }

    /** Puts a successful API answer in the in-memory cache under the component id, and returns it. */
    private Map<String, Object> cache(String id, Map<String, Object> answer) {
        apiCache.put(id, answer);
        return answer;
    }

    /**
     * Puts the API meta properties first in an answer: {@link #META_SOURCE} is {@link #SOURCE_API}, and
     * {@link #META_SOURCE_API} is the query URL that was called (left out where no query was made).
     */
    Map<String, Object> withApiMeta(Map<String, Object> answer, String queryUrl) {
        Map<String, Object> withMeta = new LinkedHashMap<>();
        withMeta.put(META_SOURCE, SOURCE_API);
        if (queryUrl != null) {
            withMeta.put(META_SOURCE_API, queryUrl);
        }
        withMeta.put(META_SOURCE_API_POOL, apiPool());
        // false here; the memory-cache hit in data() flips it to true on the way out
        withMeta.put(META_SOURCE_CACHED, Boolean.FALSE);
        withMeta.putAll(answer);
        return withMeta;
    }

    /**
     * Which ecosyste.ms pool an API request uses, given how this provider is configured: an API key wins
     * (an authenticated request is not on either shared pool), then the polite pool if an email is set,
     * otherwise the public pool.
     */
    private String apiPool() {
        if (apiKey != null) {
            return POOL_API_KEY;
        }
        return politePoolEmail != null ? POOL_POLITE : POOL_PUBLIC;
    }

    /**
     * Puts the local meta properties first in an answer: {@link #META_SOURCE} is {@link #SOURCE_LOCAL},
     * and {@link #META_SOURCE_CDB} is the cache's build record.
     */
    Map<String, Object> withLocalMeta(Map<String, Object> answer) {
        Map<String, Object> withMeta = new LinkedHashMap<>();
        withMeta.put(META_SOURCE, SOURCE_LOCAL);
        withMeta.put(META_SOURCE_CDB, buildInfo);
        // a local-cache hit is not the in-memory cache
        withMeta.put(META_SOURCE_CACHED, Boolean.FALSE);
        withMeta.putAll(answer);
        return withMeta;
    }

    /**
     * Which of the three answers a lookup result is: the curated package where it matched one, the
     * candidates where it matched several, the unmatched status where it matched none. Pure, so the
     * mapping can be tested from recorded responses; the version and the source are added by the caller.
     */
    Map<String, Object> answer(List<JsonNode> packages) {
        if (packages.isEmpty()) {
            return unmatched();
        }
        if (packages.size() > 1) {
            return ambiguous(packages);
        }
        return curatePackage(packages.get(0));
    }

    // ------------------------------------------------------------------------------------------------
    // choosing what to ask ecosyste.ms
    // ------------------------------------------------------------------------------------------------

    /**
     * The lookup URL for an id, or null if the packages API cannot be asked about it.
     *
     * <p>A purl is looked up by its coordinates, with any version taken off: the version is not part of
     * what identifies the package, and is used for a separate request. A repository URL is looked up by
     * repository. Anything else -- a CPE, an empty coordinate -- has no lookup.</p>
     */
    String lookupUrl(String id) {
        if (id.startsWith("pkg:")) {
            String purl = basePurl(id);
            return baseUrl + "/packages/lookup?purl=" + encode(purl);
        }
        if (id.startsWith("http://") || id.startsWith("https://")) {
            return baseUrl + "/packages/lookup?repository_url=" + encode(id);
        }
        return null;
    }

    /**
     * A purl with its version, qualifiers and subpath removed, leaving the coordinates that identify the
     * package: <code>pkg:npm/base62@3.0.0?foo=bar#sub</code> becomes <code>pkg:npm/base62</code>.
     */
    static String basePurl(String purl) {
        String coordinates = purl;
        int subpath = coordinates.indexOf('#');
        if (subpath >= 0) {
            coordinates = coordinates.substring(0, subpath);
        }
        int qualifiers = coordinates.indexOf('?');
        if (qualifiers >= 0) {
            coordinates = coordinates.substring(0, qualifiers);
        }
        int version = coordinates.lastIndexOf('@');
        // only an '@' after the scheme separates a version; "pkg:" itself has no '@'
        if (version > "pkg:".length()) {
            coordinates = coordinates.substring(0, version);
        }
        return coordinates;
    }

    /**
     * The version a purl names, or null if it names none: the part after the last <code>@</code>, once
     * qualifiers and the subpath are off.
     */
    static String purlVersion(String purl) {
        if (!purl.startsWith("pkg:")) {
            return null;
        }
        String coordinates = purl;
        int subpath = coordinates.indexOf('#');
        if (subpath >= 0) {
            coordinates = coordinates.substring(0, subpath);
        }
        int qualifiers = coordinates.indexOf('?');
        if (qualifiers >= 0) {
            coordinates = coordinates.substring(0, qualifiers);
        }
        int at = coordinates.lastIndexOf('@');
        if (at <= "pkg:".length() || at == coordinates.length() - 1) {
            return null;
        }
        return coordinates.substring(at + 1);
    }

    // ------------------------------------------------------------------------------------------------
    // curating what ecosyste.ms answers -- pure, no network, so the mapping can be tested from fixtures
    // ------------------------------------------------------------------------------------------------

    /**
     * A package record, as ecosyste.ms returns it, with the {@link #IGNORED_KEYS} filtered out and the
     * maintainers rule applied. The whole record is read and passed through -- it is not reduced to a
     * chosen few fields -- so the metrics a reader wants (stars, forks, issues and watchers under
     * <code>repo_metadata</code>, the download and dependent counts, the maintainers) are all present,
     * under the names ecosyste.ms gives them.
     *
     * @see #applyMaintainersRule(Map)
     */
    Map<String, Object> curatePackage(JsonNode pkg) {
        Map<String, Object> data = filtered(pkg);
        applyMaintainersRule(data);
        promoteRepositoryMetrics(data);
        return data;
    }

    /** A version record, as ecosyste.ms returns it, with the {@link #IGNORED_KEYS} filtered out. */
    Map<String, Object> curateVersion(JsonNode node) {
        return filtered(node);
    }

    /**
     * A record read in full and then pruned of its {@link #IGNORED_KEYS}. The record is parsed into an
     * ordered map, which keeps the order and the nesting ecosyste.ms used, and the blacklisted paths are
     * removed from it, nested paths included.
     */
    private Map<String, Object> filtered(JsonNode record) {
        Map<String, Object> data = JSON.convertValue(record, RECORD);
        prune(data, "");
        return data;
    }

    /**
     * Removes the {@link #IGNORED_KEYS} from a record, in place. A key is named by the dot-path to it, so
     * a key inside a nested object is reached by recursing into that object and extending the path.
     */
    private static void prune(Map<String, Object> map, String prefix) {
        Iterator<Map.Entry<String, Object>> entries = map.entrySet().iterator();
        while (entries.hasNext()) {
            Map.Entry<String, Object> entry = entries.next();
            String path = prefix.isEmpty() ? entry.getKey() : prefix + "." + entry.getKey();
            if (IGNORED_KEYS.contains(path)) {
                entries.remove();
            } else if (entry.getValue() instanceof Map<?, ?> nested) {
                @SuppressWarnings("unchecked")
                Map<String, Object> child = (Map<String, Object>) nested;
                prune(child, path);
            }
        }
    }

    /**
     * Sets the maintainers field to {@link #MAINTAINERS_NOT_APPLICABLE} and explains why, where the
     * ecosystem is one of {@link #MAINTAINERS_WITHOUT_ACCOUNTS} and the record carries no maintainers.
     *
     * <p>This fires only when the maintainers field is actually empty or absent: a record that does list
     * maintainers is left as it is, so a real list is never overwritten. Where it does fire, the field
     * becomes <code>"n/a"</code> and a {@link #MAINTAINERS_NOTE} beside it says why -- so an empty list is
     * not read as "no maintainers" where the truth is "this registry does not have the concept".</p>
     */
    private void applyMaintainersRule(Map<String, Object> data) {
        Object maintainers = data.get(MAINTAINERS_FIELD);
        boolean empty = maintainers == null
                || (maintainers instanceof List<?> list && list.isEmpty());
        if (!empty) {
            return;
        }
        Object ecosystem = data.get(ECOSYSTEM_FIELD);
        if (!(ecosystem instanceof String name)) {
            return;
        }
        String note = MAINTAINERS_WITHOUT_ACCOUNTS.get(name.toLowerCase(Locale.ROOT));
        if (note == null) {
            return;
        }
        data.put(MAINTAINERS_FIELD, MAINTAINERS_NOT_APPLICABLE);
        data.put(MAINTAINERS_NOTE, note);
    }

    /**
     * Copies the {@link #PROMOTED_REPO_METRICS} from the nested {@link #REPO_METADATA} up to the top level
     * of the answer, where a consumer that shows flat properties can see them. A metric that is absent is
     * not copied, and a package with no repository has nothing to copy; the values remain in
     * <code>repo_metadata</code> as well.
     */
    private static void promoteRepositoryMetrics(Map<String, Object> data) {
        if (!(data.get(REPO_METADATA) instanceof Map<?, ?> repo)) {
            return;
        }
        for (String metric : PROMOTED_REPO_METRICS) {
            Object value = repo.get(metric);
            if (value != null) {
                data.put(metric, value);
            }
        }
    }

    /** An answer that says the id matched no package. */
    private Map<String, Object> unmatched() {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put(STATUS, UNMATCHED);
        return answer;
    }

    /**
     * An answer that reports a failed lookup under {@link #API_ERROR}: the status the API answered with
     * (left out when there was none -- the API could not be reached) and the error text.
     *
     * @param statusCode the HTTP status, or 0 if no response was received
     * @param message the error text the API returned, or why the request could not be made
     */
    Map<String, Object> apiError(int statusCode, String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        if (statusCode > 0) {
            error.put("statusCode", Integer.valueOf(statusCode));
        }
        error.put("message", message);
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put(API_ERROR, error);
        return answer;
    }

    /** An answer that offers the several packages a lookup matched as candidates. */
    private Map<String, Object> ambiguous(List<JsonNode> packages) {
        List<Map<String, Object>> candidates = new ArrayList<>();
        for (JsonNode pkg : packages) {
            candidates.add(curatePackage(pkg));
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put(NOTE, "the lookup matched " + packages.size() + " packages known to ecosyste.ms. They "
                + "are offered as candidates, in the order ecosyste.ms returned them.");
        answer.put(CANDIDATES, candidates);
        return answer;
    }

    // ------------------------------------------------------------------------------------------------
    // the local critical-packages cache
    // ------------------------------------------------------------------------------------------------

    /**
     * What the local cache has for an id, or null if there is no cache, the id is not something the cache
     * is keyed by, or the cache has no such package. A null sends the query on to the API.
     *
     * <p>The cache is keyed by purl; an id that is a repository URL is looked up by repository instead, to
     * match the API's repository fallback. A CPE, or anything else, has no local lookup.</p>
     *
     * @throws ServiceUnavailableException if the cache is present but the query against it failed
     */
    Map<String, Object> localLookup(String id) throws ServiceUnavailableException {
        if (db == null) {
            return null;
        }
        // one connection is reused for every query, so queries are serialised on it
        synchronized (db) {
            try {
                return queryLocal(db, id);
            } catch (SQLException failed) {
                throw new ServiceUnavailableException("the local critical-packages cache query failed for "
                        + id, failed);
            }
        }
    }

    /**
     * Runs a package lookup against a connection and maps the row to the answer, the advisories and the
     * maintainers rule included; null where the id is not one the cache is keyed by, or the package is
     * not in the cache. Package-private and taking the connection so it can be tested against a cache
     * built in a test.
     */
    Map<String, Object> queryLocal(Connection connection, String id) throws SQLException {
        String sql;
        String value;
        if (id.startsWith("pkg:")) {
            sql = SELECT_BY_PURL;
            value = basePurl(id);
        } else if (id.startsWith("http://") || id.startsWith("https://")) {
            sql = SELECT_BY_REPOSITORY;
            value = id;
        } else {
            return null;
        }
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, value);
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next()) {
                    return null;
                }
                Map<String, Object> pkg = packageRow(row);
                long packageId = row.getLong("id");
                List<Map<String, Object>> advisories = advisoriesFor(connection, packageId);
                if (!advisories.isEmpty()) {
                    pkg.put("advisories", advisories);
                }
                applyMaintainersRule(pkg);
                promoteRepositoryMetrics(pkg);
                return pkg;
            }
        }
    }

    /**
     * The answer for a package row, built to read the same as the API's: the same keys for the same
     * things (<code>repository_url</code>, <code>normalized_licenses</code>, the <code>repo_metadata</code>
     * metrics), a null column left out rather than reported empty. What the cache does not have -- the
     * registry links, the maintainers, the watcher count -- is simply absent.
     */
    private Map<String, Object> packageRow(ResultSet row) throws SQLException {
        Map<String, Object> pkg = new LinkedHashMap<>();
        putString(pkg, "name", row, "name");
        putString(pkg, "ecosystem", row, "ecosystem");
        putString(pkg, "namespace", row, "namespace");
        putString(pkg, "description", row, "description");
        putString(pkg, "homepage", row, "homepage");
        putString(pkg, "repository_url", row, "repository_url");
        putString(pkg, "licenses", row, "licenses");
        putJsonArray(pkg, "normalized_licenses", row, "normalized_licenses");
        putKeywords(pkg, row);
        putString(pkg, "latest_release_number", row, "latest_version");
        putNumber(pkg, "versions_count", row, "versions_count");
        putNumber(pkg, "downloads", row, "downloads");
        putString(pkg, "downloads_period", row, "downloads_period");
        putNumber(pkg, "dependent_packages_count", row, "dependent_packages_count");
        putNumber(pkg, "dependent_repos_count", row, "dependent_repos_count");
        putString(pkg, "first_release_published_at", row, "first_release_at");
        putString(pkg, "latest_release_published_at", row, "latest_release_at");
        putString(pkg, "last_synced_at", row, "last_synced_at");
        putString(pkg, "purl", row, "purl");

        Map<String, Object> repo = repositoryMetadata(row);
        if (!repo.isEmpty()) {
            pkg.put(REPO_METADATA, repo);
        }
        return pkg;
    }

    /** The <code>repo_metadata</code> object from the joined columns, empty where the package has no repository. */
    private Map<String, Object> repositoryMetadata(ResultSet row) throws SQLException {
        Map<String, Object> repo = new LinkedHashMap<>();
        putString(repo, "owner", row, "owner");
        putString(repo, "repo_name", row, "repo_name");
        putString(repo, "full_name", row, "full_name");
        putString(repo, "host", row, "host");
        putString(repo, "language", row, "language");
        putNumber(repo, "stargazers_count", row, "stargazers_count");
        putNumber(repo, "forks_count", row, "forks_count");
        putNumber(repo, "open_issues_count", row, "open_issues_count");
        putBoolean(repo, "archived", row, "archived");
        putBoolean(repo, "fork", row, "fork");
        return repo;
    }

    /** The advisories attached to a package: a list of records, newest first, empty where there are none. */
    private List<Map<String, Object>> advisoriesFor(Connection connection, long packageId)
            throws SQLException {
        List<Map<String, Object>> advisories = new ArrayList<>();
        try (PreparedStatement statement = connection.prepareStatement(SELECT_ADVISORIES)) {
            statement.setLong(1, packageId);
            try (ResultSet row = statement.executeQuery()) {
                while (row.next()) {
                    Map<String, Object> advisory = new LinkedHashMap<>();
                    putString(advisory, "uuid", row, "uuid");
                    putString(advisory, "url", row, "url");
                    putString(advisory, "title", row, "title");
                    putString(advisory, "severity", row, "severity");
                    putString(advisory, "published_at", row, "published_at");
                    double cvss = row.getDouble("cvss_score");
                    if (!row.wasNull()) {
                        advisory.put("cvss_score", Double.valueOf(cvss));
                    }
                    advisories.add(advisory);
                }
            }
        }
        return advisories;
    }

    /** The cache's build record, read once in {@link #init(Context)}; empty if it cannot be read. */
    Map<String, Object> readBuildInfo(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(SELECT_BUILD_INFO);
             ResultSet row = statement.executeQuery()) {
            Map<String, Object> info = new LinkedHashMap<>();
            if (row.next()) {
                putString(info, "built_at", row, "built_at");
                putNumber(info, "package_count", row, "package_count");
                putNumber(info, "version_count", row, "version_count");
                putNumber(info, "advisory_count", row, "advisory_count");
            }
            return info;
        }
    }

    /** Puts a text column into a record, leaving it out if the column is null or blank. */
    private static void putString(Map<String, Object> data, String key, ResultSet row, String column)
            throws SQLException {
        String value = row.getString(column);
        if (value != null && !value.isBlank()) {
            data.put(key, value.trim());
        }
    }

    /** Puts a numeric column into a record, leaving it out if the column is null. */
    private static void putNumber(Map<String, Object> data, String key, ResultSet row, String column)
            throws SQLException {
        long value = row.getLong(column);
        if (!row.wasNull()) {
            data.put(key, Long.valueOf(value));
        }
    }

    /** Puts a 0/1 column into a record as a boolean, leaving it out if the column is null. */
    private static void putBoolean(Map<String, Object> data, String key, ResultSet row, String column)
            throws SQLException {
        int value = row.getInt(column);
        if (!row.wasNull()) {
            data.put(key, Boolean.valueOf(value != 0));
        }
    }

    /** Puts a JSON-array column (e.g. <code>["MIT"]</code>) into a record as a list, or its raw text if it will not parse. */
    private static void putJsonArray(Map<String, Object> data, String key, ResultSet row, String column)
            throws SQLException {
        String value = row.getString(column);
        if (value == null || value.isBlank()) {
            return;
        }
        try {
            List<String> list = JSON.readValue(value, new TypeReference<List<String>>() {});
            if (!list.isEmpty()) {
                data.put(key, list);
            }
        } catch (IOException notJson) {
            data.put(key, value.trim());
        }
    }

    /** Puts the space-separated <code>keywords</code> column into a record as <code>keywords_array</code>. */
    private static void putKeywords(Map<String, Object> data, ResultSet row) throws SQLException {
        String value = row.getString("keywords");
        if (value == null || value.isBlank()) {
            return;
        }
        List<String> keywords = new ArrayList<>();
        for (String keyword : value.trim().split("\\s+")) {
            if (!keyword.isEmpty()) {
                keywords.add(keyword);
            }
        }
        if (!keywords.isEmpty()) {
            data.put("keywords_array", keywords);
        }
    }

    // ------------------------------------------------------------------------------------------------
    // reaching ecosyste.ms
    // ------------------------------------------------------------------------------------------------

    /**
     * The details of a version of a package, or null if they cannot be fetched. Best effort: the package
     * is answered either way, so a version that 404s or a request that fails costs the version block and
     * nothing else.
     */
    private Map<String, Object> fetchVersion(JsonNode pkg, String version) {
        String url = versionUrl(pkg, version);
        if (url == null) {
            return null;
        }
        try {
            JsonNode node = get(url);
            return node != null && node.isObject() ? curateVersion(node) : null;
        } catch (ApiException cannotFetch) {
            // the version is an extra on top of the package: its failure is not reported as api-error,
            // the package is simply answered without the version block
            LOG.debug("could not fetch version {}, answering without it: {}", version,
                    cannotFetch.getMessage());
            return null;
        }
    }

    /**
     * The URL of a version of a package, or null if it cannot be built. The package record carries a
     * <code>versions_url</code> (the list of its versions, with the package name already encoded the way
     * ecosyste.ms expects); the version is appended to it. Where that link is absent, the per-version
     * endpoint is built from the registry name and the package name instead.
     */
    String versionUrl(JsonNode pkg, String version) {
        String versionsUrl = text(pkg.get("versions_url"));
        if (versionsUrl != null) {
            return versionsUrl + (versionsUrl.endsWith("/") ? "" : "/") + encode(version);
        }
        String registry = pkg.path("registry").path("name").asText(null);
        String name = text(pkg.get("name"));
        if (registry == null || name == null) {
            return null;
        }
        return baseUrl + "/registries/" + encode(registry) + "/packages/" + encode(name)
                + "/versions/" + encode(version);
    }

    /**
     * A request URL with the polite-pool <code>mailto</code> parameter appended, where one is configured;
     * the URL unchanged otherwise. The parameter joins an existing query string with <code>&amp;</code>
     * and starts one with <code>?</code>, so it works on the lookup URLs (which already have a query) and
     * the version URLs (which do not). See {@link #POLITE_POOL_PROPERTY}.
     */
    String withPolitePool(String url) {
        if (politePoolEmail == null) {
            return url;
        }
        String separator = url.indexOf('?') >= 0 ? "&" : "?";
        return url + separator + MAILTO_PARAM + "=" + encode(politePoolEmail);
    }

    /**
     * The JSON a GET of a url returns. A 404 is answered with an empty array, so a lookup that matched
     * nothing reads the same as one the API has no row for. Anything else that is not a 2xx, and any
     * failure to reach the API or read its answer, is an {@link ApiException} carrying what went wrong --
     * which the caller turns into an {@link #API_ERROR} rather than throwing.
     */
    private JsonNode get(String url) throws ApiException {
        String requestUrl = withPolitePool(url);
        LOG.debug("GET {}", requestUrl);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(requestUrl))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/json")
                .header("User-Agent", "sbomble-ecosystems")
                .GET();
        if (apiKey != null) {
            request.header("Authorization", "Bearer " + apiKey);
        }
        try {
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            int status = response.statusCode();
            if (status == 404) {
                return JSON.createArrayNode();
            }
            if (status < 200 || status >= 300) {
                throw new ApiException(status, errorText(status, response.body()));
            }
            try {
                return JSON.readTree(response.body());
            } catch (IOException notJson) {
                throw new ApiException(status, "the response from ecosyste.ms was not valid json: "
                        + notJson.getMessage());
            }
        } catch (IOException cannotReach) {
            throw new ApiException(0, "could not reach ecosyste.ms: " + cannotReach.getMessage());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new ApiException(0, "interrupted while reaching ecosyste.ms");
        }
    }

    /** The error text of a failed response: its body, trimmed and capped, or the bare status if empty. */
    private static String errorText(int status, String body) {
        String text = body == null ? "" : body.trim();
        if (text.isEmpty()) {
            return "ecosyste.ms answered with HTTP " + status + " and no body";
        }
        return text.length() > MAX_ERROR_TEXT ? text.substring(0, MAX_ERROR_TEXT) + "…" : text;
    }

    /**
     * A lookup request that failed, carrying what an {@link #API_ERROR} reports: the HTTP status the API
     * answered with -- 0 if the API could not be reached at all -- and the error text.
     */
    private static final class ApiException extends Exception {
        final int statusCode;

        ApiException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }
    }

    // ------------------------------------------------------------------------------------------------
    // small helpers
    // ------------------------------------------------------------------------------------------------

    /** The packages of a lookup result: the array it is, or the single object it is, or none. */
    static List<JsonNode> asList(JsonNode node) {
        List<JsonNode> packages = new ArrayList<>();
        if (node == null || node.isNull()) {
            return packages;
        }
        if (node.isArray()) {
            node.forEach(packages::add);
        } else if (node.isObject()) {
            packages.add(node);
        }
        return packages;
    }

    /** The text of a node, null if it is missing, not textual, or blank. */
    private static String text(JsonNode node) {
        if (node != null && node.isTextual()) {
            String value = node.asText().trim();
            return value.isEmpty() ? null : value;
        }
        return null;
    }

    /** A value made safe to put in a query string or a path segment. */
    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
