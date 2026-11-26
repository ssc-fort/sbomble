/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.reproduciblecentral;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

/**
 * The bundled Reproducible Central index, read from the classpath. It is produced by
 * {@value JVMReproducibleCentralDataProvider#DB_SCRIPT} and sharded by artifact: the rebuilt versions of
 * <code>groupId:artifactId</code> are listed in {@value #INDEX_DIR}<code>/&lt;groupid&gt;/&lt;artifactid&gt;.tsv</code>
 * (both lower-cased, see {@link #shardResource(String, String)}), one tab-separated line per version:
 *
 * <pre>
 * key  succeeded  file  sha512  buildcompare  buildinfo
 * </pre>
 *
 * <p>where <code>key</code> is <code>groupId:artifactId:version</code> (exact case). A version that has no line has
 * not been rebuilt. Only the one small file of the artifact asked about is read per lookup, so nothing is held in
 * memory -- the whole index has ~450k lines.</p>
 *
 * @author jens dietrich
 */
public class ReproducibleCentralIndex {

    /** The folder on the classpath that holds the index. */
    public static final String INDEX_DIR = "reproducible-central";

    /** The extension of an index file. */
    static final String SHARD_SUFFIX = ".tsv";

    /** The number of columns of an index line. */
    static final int COLUMNS = 6;

    /**
     * What the index records about a rebuilt artifact version.
     *
     * @param succeeded    whether the rebuild reproduced the artifact: none of its files differed from (or was
     *                     missing compared with) the one published on Maven Central, and at least one was identical
     * @param file         the artifact's main file, e.g. <code>gson-2.13.0.jar</code>
     * @param sha512       the sha512 of the main file as rebuilt; it is the published file's iff the file was
     *                     reproduced
     * @param buildcompare the path of the comparison record in the Reproducible Central repository
     * @param buildinfo    the path of the build record the file and hash come from
     */
    public record Rebuild(boolean succeeded, String file, String sha512, String buildcompare, String buildinfo) {}

    private final ClassLoader resources;

    /**
     * @param resources the class loader the index files are read through
     */
    public ReproducibleCentralIndex(ClassLoader resources) {
        this.resources = resources;
    }

    /**
     * The index file of an artifact, on the classpath: <code>reproducible-central/&lt;groupid&gt;/&lt;artifactid&gt;.tsv</code>,
     * lower-cased exactly as the script lower-cases it (Python's <code>str.lower()</code>, which matches
     * {@link Locale#ROOT} for the characters Maven coordinates use).
     */
    static String shardResource(String groupId, String artifactId) {
        return INDEX_DIR + "/" + groupId.toLowerCase(Locale.ROOT) + "/" + artifactId.toLowerCase(Locale.ROOT)
                + SHARD_SUFFIX;
    }

    /**
     * The rebuild of an artifact version.
     *
     * @param coordinates the artifact version
     * @return what the index records about its rebuild, or empty if it has not been rebuilt
     * @throws UncheckedIOException if the index file exists but cannot be read -- a broken bundle, not an answer
     */
    public Optional<Rebuild> lookup(MavenPurl coordinates) {
        String resource = shardResource(coordinates.groupId(), coordinates.artifactId());
        String key = coordinates.key();
        try (InputStream in = resources.getResourceAsStream(resource)) {
            if (in == null) {
                return Optional.empty();
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab < 0 || !key.equals(line.substring(0, tab))) {
                    continue;
                }
                String[] columns = line.split("\t", -1);
                if (columns.length < COLUMNS) {
                    throw new IllegalStateException("malformed line in " + resource + ", expected " + COLUMNS
                            + " tab-separated columns: " + line);
                }
                return Optional.of(new Rebuild(Boolean.parseBoolean(columns[1]), columns[2], columns[3],
                        columns[4], columns[5]));
            }
            return Optional.empty();
        } catch (IOException cannotRead) {
            throw new UncheckedIOException("the bundled index file " + resource + " could not be read", cannotRead);
        }
    }
}
