/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.reproduciblecentral;

import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.Context;
import io.sbomble.spi.ServiceUnavailableException;
import org.slf4j.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;

/**
 * A component data provider that says whether a Maven artifact has been independently rebuilt from source by
 * <a href="https://github.com/jvm-repo-rebuild/reproducible-central">Reproducible Central</a>, and if so whether the
 * rebuild reproduced the artifact published on Maven Central.
 *
 * <p>A component is identified by its purl. Only <code>pkg:maven/&lt;groupId&gt;/&lt;artifactId&gt;@&lt;version&gt;</code>
 * purls can be looked up (see {@link MavenPurl}); any other id -- another purl type, a versionless purl, something
 * that is not a purl -- is answered with {@link #ATTEMPTED} <code>false</code> and a {@link #NOTE} saying why, rather
 * than refused.</p>
 *
 * <p>There is <em>no network and no cache</em>: every answer comes from an index bundled in this plugin's jar and
 * read from the classpath ({@link ReproducibleCentralIndex}). It is produced by {@value #DB_SCRIPT}, which clones
 * Reproducible Central and writes the index under <code>src/main/resources/{@value ReproducibleCentralIndex#INDEX_DIR}</code>
 * and the build record {@value #PROPERTIES_RESOURCE} (the repository URL, the commit and its timestamp). Both are
 * git-ignored and must exist before the plugin is built -- see {@link #init(Context)}.</p>
 *
 * <p>An answer has the source meta properties first ({@link #META_SOURCE} is {@value #SOURCE_LOCAL}, then
 * {@link #META_SOURCE_URL}, {@link #META_SOURCE_VERSION} and {@link #META_SOURCE_PUBLISHED}), followed by:</p>
 * <ul>
 *   <li>{@link #ATTEMPTED}: whether Reproducible Central has rebuilt the artifact version and compared it with the
 *       published one (a <code>.buildcompare</code> record covers it). Always present.</li>
 *   <li>where attempted: {@link #SUCCEEDED} (whether the artifact was reproduced), {@link #FILE} (its main file),
 *       {@link #SHA512} (of that file as rebuilt -- the published file's hash iff it was reproduced),
 *       {@link #RECORD} (the path of the <code>.buildcompare</code> in the repository) and {@link #BUILDINFO} (the
 *       path of the <code>.buildinfo</code> the file and hash come from);</li>
 *   <li>where the id could not be looked up at all: a {@link #NOTE} saying why.</li>
 * </ul>
 *
 * @author jens dietrich
 */
public class JVMReproducibleCentralDataProvider implements ComponentDataProvider {

    private Logger LOG = null;

    /** The build record on the classpath, carrying the source URL, commit and commit timestamp. */
    static final String PROPERTIES_RESOURCE = "reproducible-central.properties";

    /** The script that produces the index and {@link #PROPERTIES_RESOURCE}. */
    static final String DB_SCRIPT = "fetch-data.py";

    /** The key of the build record that holds the number of indexed artifact versions. */
    static final String COUNT_PROPERTY = "reproducible-central.artifacts.count";

    /** Whether a rebuild of the artifact version has been attempted. */
    public static final String ATTEMPTED = "attempted";

    /** Whether the attempted rebuild reproduced the artifact. Only present where {@link #ATTEMPTED} is true. */
    public static final String SUCCEEDED = "succeeded";

    /** The artifact's main file, e.g. <code>gson-2.13.0.jar</code>. */
    public static final String FILE = "file";

    /** The sha512 of the main file as rebuilt. */
    public static final String SHA512 = "sha512";

    /** The path of the comparison record (<code>.buildcompare</code>) in the Reproducible Central repository. */
    public static final String RECORD = "record";

    /** The path of the build record (<code>.buildinfo</code>) in the Reproducible Central repository. */
    public static final String BUILDINFO = "buildinfo";

    /** Why the id could not be looked up. Only present where it could not. */
    public static final String NOTE = "note";

    /** The first meta property of every answer: where it came from, always {@link #SOURCE_LOCAL}. */
    public static final String META_SOURCE = "sbomble.source";

    /** The value of {@link #META_SOURCE}: the answer came from the bundled Reproducible Central index. */
    public static final String SOURCE_LOCAL = "LOCAL REPRODUCIBLE CENTRAL DB";

    /** A meta property: the URL of the Reproducible Central repository. From {@value #PROPERTIES_RESOURCE}. */
    public static final String META_SOURCE_URL = "sbomble.source.url";

    /** A meta property: the commit of the repository the index was built from. From {@value #PROPERTIES_RESOURCE}. */
    public static final String META_SOURCE_VERSION = "sbomble.source.version";

    /** A meta property: the timestamp of that commit. From {@value #PROPERTIES_RESOURCE}. */
    public static final String META_SOURCE_PUBLISHED = "sbomble.source.published";

    /**
     * The class loader resources are resolved through. It is the plugin's own by default; a test can point it at a
     * loader that has, or has not, the bundled resources via {@link #useResourceLoader(ClassLoader)}.
     */
    private ClassLoader resources = getClass().getClassLoader();

    /** The bundled index, set in {@link #init(Context)}. Null until initialised. */
    private ReproducibleCentralIndex index = null;

    /** The build record read from {@value #PROPERTIES_RESOURCE}: the source meta prefixed to every answer. */
    private Map<String, Object> sourceMeta = Map.of();

    /**
     * Points this provider at a different class loader for resolving its resources. For tests only, and only
     * before {@link #init(Context)}.
     */
    void useResourceLoader(ClassLoader loader) {
        this.resources = loader;
    }

    @Override
    public void init(Context context) throws ServiceUnavailableException {
        ComponentDataProvider.super.init(context);
        LOG = getLogger(ComponentDataProvider.class);

        Properties record = loadBuildRecord();
        if (record == null) {
            throw new ServiceUnavailableException(
                    "the Reproducible Central index has not been built: the plugin reads a local index of "
                    + "Reproducible Central (https://github.com/jvm-repo-rebuild/reproducible-central) from its "
                    + "classpath (the '" + ReproducibleCentralIndex.INDEX_DIR + "' folder and the build record '"
                    + PROPERTIES_RESOURCE + "'), and the build record is missing. Run " + DB_SCRIPT
                    + " to clone or refresh the repository and populate src/main/resources before building the "
                    + "plugin.");
        }
        String count = record.getProperty(COUNT_PROPERTY, "").trim();
        if (count.isEmpty() || "0".equals(count)) {
            throw new ServiceUnavailableException("the Reproducible Central build record " + PROPERTIES_RESOURCE
                    + " lists no rebuilt artifacts; the index is empty or was not built completely -- run "
                    + DB_SCRIPT + " and rebuild the plugin.");
        }

        this.sourceMeta = sourceMeta(record);
        this.index = new ReproducibleCentralIndex(resources);
        LOG.info("Reproducible Central data provider initialised from the bundled index: {} rebuilt artifact "
                + "versions, repository {} at commit {} ({})", count,
                sourceMeta.getOrDefault(META_SOURCE_URL, "unknown"),
                sourceMeta.getOrDefault(META_SOURCE_VERSION, "unknown"),
                sourceMeta.getOrDefault(META_SOURCE_PUBLISHED, "unknown"));
    }

    @Override
    public void available() throws ServiceUnavailableException {
        if (index == null) {
            throw new ServiceUnavailableException("this service has not been initialised");
        }
    }

    @Override
    public String id() {
        // a short id, so a setting would read as sbomble.service.reproducible-central.*, not the class name
        return "reproducible-central";
    }

    @Override
    public String name() {
        return "Reproducibility data from Reproducible Central";
    }

    @Override
    public String about() {
        return "Whether a Maven artifact has been rebuilt from source and found reproducible, sourced from a "
                + "local index of Reproducible Central: https://github.com/jvm-repo-rebuild/reproducible-central";
    }

    /**
     * What Reproducible Central records about a component.
     *
     * @param purl the component's package url, e.g. <code>pkg:maven/com.google.code.gson/gson@2.13.0</code>
     * @throws IllegalArgumentException if no id was given at all
     * @throws ServiceUnavailableException if the service was never initialised, or the bundled index is broken
     */
    @Override
    public Map<String, Object> data(String purl) throws ServiceUnavailableException {
        available();
        if (purl == null || purl.trim().isEmpty()) {
            throw new IllegalArgumentException("the purl of a component must not be empty");
        }
        String id = purl.trim();
        LOG.info("requesting Reproducible Central data for: {}", id);

        MavenPurl coordinates;
        try {
            coordinates = MavenPurl.parse(id);
        } catch (MavenPurl.NotAMavenPurlException notMaven) {
            LOG.debug("{} cannot be looked up in Reproducible Central: {}", id, notMaven.getMessage());
            return withMeta(notLookedUp(notMaven.getMessage()));
        }

        Optional<ReproducibleCentralIndex.Rebuild> rebuild;
        try {
            rebuild = index.lookup(coordinates);
        } catch (RuntimeException broken) {
            throw new ServiceUnavailableException("the bundled Reproducible Central index could not be read for "
                    + coordinates.key() + "; rebuild the plugin with " + DB_SCRIPT, broken);
        }
        return withMeta(rebuild.map(JVMReproducibleCentralDataProvider::attempted)
                .orElseGet(JVMReproducibleCentralDataProvider::notAttempted));
    }

    /** The answer for a rebuilt artifact version. */
    private static Map<String, Object> attempted(ReproducibleCentralIndex.Rebuild rebuild) {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put(ATTEMPTED, Boolean.TRUE);
        answer.put(SUCCEEDED, rebuild.succeeded());
        answer.put(FILE, rebuild.file());
        answer.put(SHA512, rebuild.sha512());
        answer.put(RECORD, rebuild.buildcompare());
        answer.put(BUILDINFO, rebuild.buildinfo());
        return answer;
    }

    /** The answer for a Maven artifact version Reproducible Central has not rebuilt. */
    private static Map<String, Object> notAttempted() {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put(ATTEMPTED, Boolean.FALSE);
        return answer;
    }

    /** The answer for an id that cannot be looked up, with the reason. */
    private static Map<String, Object> notLookedUp(String reason) {
        Map<String, Object> answer = notAttempted();
        answer.put(NOTE, reason);
        return answer;
    }

    /**
     * Puts the source meta properties first in an answer: {@link #META_SOURCE} is {@link #SOURCE_LOCAL}, followed by
     * the repository URL, commit and commit timestamp read from {@value #PROPERTIES_RESOURCE}.
     */
    Map<String, Object> withMeta(Map<String, Object> answer) {
        Map<String, Object> withMeta = new LinkedHashMap<>();
        withMeta.put(META_SOURCE, SOURCE_LOCAL);
        withMeta.putAll(sourceMeta);
        withMeta.putAll(answer);
        return withMeta;
    }

    /**
     * Reads the build record {@value #PROPERTIES_RESOURCE}.
     *
     * @return the record, or null if it is not on the classpath
     * @throws ServiceUnavailableException if it is there but cannot be read
     */
    private Properties loadBuildRecord() throws ServiceUnavailableException {
        try (InputStream in = resources.getResourceAsStream(PROPERTIES_RESOURCE)) {
            if (in == null) {
                return null;
            }
            Properties properties = new Properties();
            properties.load(in);
            return properties;
        } catch (IOException cannotRead) {
            throw new ServiceUnavailableException("the Reproducible Central build record " + PROPERTIES_RESOURCE
                    + " could not be read", cannotRead);
        }
    }

    /** The source meta from the build record: the URL, commit and timestamp, each left out if it is not set. */
    private static Map<String, Object> sourceMeta(Properties record) {
        Map<String, Object> meta = new LinkedHashMap<>();
        for (String key : new String[] {META_SOURCE_URL, META_SOURCE_VERSION, META_SOURCE_PUBLISHED}) {
            String value = record.getProperty(key);
            if (value != null && !value.isBlank()) {
                meta.put(key, value.trim());
            }
        }
        return meta;
    }
}
