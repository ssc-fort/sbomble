package io.sbomble.plugin.spdx_licenses;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.Context;
import io.sbomble.spi.LicenseDataProvider;
import io.sbomble.spi.ServiceUnavailableException;
import org.slf4j.Logger;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemNotFoundException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Collections;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * License info provider based on a local copy of data from  https://github.com/spdx/license-list-data
 * @author jens dietrich
 */
public class SpdxLicenseInfoProvider implements LicenseDataProvider {

    private  Logger LOG = null;

    /** The resource folder the license details are in, filled by fetch-data.sh. */
    private static final String LICENSE_DATA_FOLDER = "licensedata";

    /** The suffix of the resources in {@link #LICENSE_DATA_FOLDER}, one file per license. */
    private static final String JSON_SUFFIX = ".json";

    /** Where fetch-data.sh records what it fetched, read once in {@link #init(Context)}. */
    private static final String PROVENANCE_RESOURCE = "licensedata.properties";

    /** The key the provenance record is answered under, last, after the license it is about. */
    public static final String PROVENANCE = "provenance";

    /** The key that says an id names no license of the list, see {@link #UNMATCHED}. */
    public static final String STATUS = "status";

    /** What {@link #STATUS} says where an id names no license of the spdx license list. */
    public static final String UNMATCHED = "could not be matched to a standard license";

    /**
     * What the provenance record says, in this order: the project the license list is published in, the
     * release the data was taken from, when it was taken, that release, and the commit the release tag
     * points at. They are the keys of {@value #PROVENANCE_RESOURCE}, and a key that file does not have is
     * left out of the record rather than reported empty.
     */
    private static final List<String> PROVENANCE_FIELDS =
            List.of("database", "release", "date", "url", "commit");

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final TypeReference<Map<String,Object>> LICENSE_RECORD = new TypeReference<>() {};

    /** The key the licenses an ambiguous name could mean are returned under, see {@link #data(String)}. */
    public static final String CANDIDATES = "candidates";

    /** The key the explanation of an ambiguous answer is returned under, and the first one of it. */
    public static final String NOTE = "note";

    /** The key the name that was matched is returned under. */
    public static final String MATCHED_NAME = "matchedName";

    /**
     * What is left of a name once an unversioned one is taken off the front of it: the version of the
     * license, and whether that version only or that version and later ones are meant. Anything else is
     * part of the name rather than a version of it.
     */
    private static final Pattern VERSION_QUALIFIER = Pattern.compile(
            "(?i)(v(ersion)?\\.?\\s*)?\\d+(\\.\\d+)*(\\s+(only|or later))?|(?i)only|or later");

    /**
     * The fields of a license record that are not answered with.
     *
     * <p>They are the text of the license over again in a form a reader does not need -- as html, as a
     * template to match a license against, and the same two for the header a file carries. What is left
     * is <code>licenseText</code>, which is the license as it reads. The duplicates are most of the size
     * of a record: four LGPL records come to half a megabyte with them and a tenth of that without.</p>
     *
     * <p>They are dropped from every record, so a license reads the same whether it was asked for by
     * name, by identifier, or as one candidate of an ambiguous name.</p>
     */
    private static final List<String> NOT_RETURNED = List.of(
            "licenseTextHtml",
            "standardLicenseTemplate",
            "standardLicenseHeader",
            "standardLicenseHeaderHtml",
            "standardLicenseHeaderTemplate");

    /**
     * Where the details of a license are, indexed by the names that license is known by: the name spdx
     * gives it and its spdx identifier. So both <code>"Affero General Public License v1.0"</code> and
     * <code>"AGPL-1.0"</code> resolve to <code>"licensedata/AGPL-1.0.json"</code>.
     *
     * <p>Both are needed because both are asked about. The id of a license node is its short name, which
     * is the spdx identifier for a license the server recognises -- so this provider is asked about
     * <code>Apache-2.0</code>, not about "Apache License 2.0" -- and the name as the document wrote it
     * for one it does not.</p>
     *
     * <p>Keys are compared ignoring case: the spelling of a license in an SBOM is not something to rely
     * on. An identifier always wins over a name, so a license can never be hidden by another license that
     * happens to be named like its identifier.</p>
     *
     * <p>A name is not quite unique in the spdx list: a license that was given a clearer id keeps the old
     * id as a deprecated one under the same name, so "GNU General Public License v2.0 only" is the name of
     * both <code>GPL-2.0-only</code> and the deprecated <code>GPL-2.0</code>. A name resolves to the
     * license that is current, see {@link #init(Context)}.</p>
     */
    private Map<String,String> LICENSE_NAMES = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    /**
     * Where the details of the licenses of an unversioned name are: the name a family of licenses shares
     * once the version is taken off it, pointing at every version of it.
     *
     * <p>A document that says "GNU Lesser General Public License" does not say which LGPL it means, and
     * spdx has no record under that name because every name it has is version qualified. Rather than
     * answer nothing, or pick a version the document never named, the answer says that the name is
     * ambiguous and offers the four licenses it could be as candidates.</p>

     * <p>Where only one license of the list carries the unversioned name, nothing was left open and it is
     * answered with as an ordinary license.</p>
     */
    private Map<String,List<String>> UNVERSIONED_NAMES = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    /**
     * Where the license data came from: the release of the spdx license list that fetch-data.sh
     * fetched, and the commit it points at. It is read once and answered with alongside every license, so
     * that a reader can tell which version of the list an answer is from -- and reproduce it.
     *
     * <p>Empty if {@value #PROVENANCE_RESOURCE} is missing or unreadable, in which case nothing is
     * claimed rather than something wrong.</p>
     */
    private Map<String,Object> PROVENANCE_RECORD = Map.of();

    @Override
    public void init(Context context) throws ServiceUnavailableException {
        LicenseDataProvider.super.init(context);

        LOG = getLogger(LicenseDataProvider.class);
        LOG.info("Initialising service: " + LicenseDataProvider.class.getName());

        // The details are read once here to build the index, and are not kept: there are several hundred
        // of them and they carry the full text of every license. What is kept is the resource path, and
        // getLicenseData reads the record again when a license is actually asked about.
        Map<String,String> index = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        // whether the license a name currently resolves to is a deprecated one, see below
        Map<String,Boolean> deprecated = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

        // the names, registered after every identifier is in so that a name can never take the key of
        // another license's identifier
        List<String[]> namesToRegister = new ArrayList<>();
        Set<String> identifiers = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

        for (String resource : licenseResources()) {
            Map<String,Object> license = getLicenseData(resource);
            if (license == null) {
                LOG.warn("ignoring unreadable spdx license data in " + resource);
                continue;
            }
            // the identifier of the license, e.g. "AGPL-1.0", which is what the server asks about for a
            // license it recognises. The file is named after it, which is the fallback if a record ever
            // came without one.
            String licenseId = text(license.get("licenseId"));
            if (licenseId == null) {
                String fileName = resource.substring(resource.lastIndexOf('/') + 1);
                licenseId = fileName.substring(0, fileName.length() - JSON_SUFFIX.length());
            }
            index.put(licenseId, resource);
            deprecated.put(licenseId, Boolean.TRUE.equals(license.get("isDeprecatedLicenseId")));
            identifiers.add(licenseId);

            // the name of the license, e.g. "Affero General Public License v1.0"
            String name = text(license.get("name"));
            if (name == null) {
                LOG.warn("ignoring spdx license data without a name in " + resource);
                continue;
            }
            namesToRegister.add(new String[] {name, resource,
                    String.valueOf(Boolean.TRUE.equals(license.get("isDeprecatedLicenseId")))});
        }

        for (String[] entry : namesToRegister) {
            String name = entry[0];
            String resource = entry[1];
            boolean isDeprecated = Boolean.parseBoolean(entry[2]);
            String held = index.get(name);
            if (held == null) {
                index.put(name, resource);
                deprecated.put(name, isDeprecated);
                continue;
            }
            if (held.equals(resource) || identifiers.contains(name)) {
                // the key is already an identifier -- either this license's own, or another license's,
                // and an identifier is never given up for a name
                continue;
            }
            // Two licenses share this name. spdx keeps the id a license used to have as a deprecated id
            // of its own, under the same name -- "GNU General Public License v2.0 only" is the name of
            // both GPL-2.0-only and the deprecated GPL-2.0 -- so answer with the one that is current.
            if (deprecated.get(name) && !isDeprecated) {
                index.put(name, resource);
                deprecated.put(name, false);
            } else if (deprecated.get(name) == isDeprecated) {
                LOG.warn("two spdx licenses are named \"" + name + "\": "
                        + held + " and " + resource + ", answering with " + held);
            }
        }

        if (index.isEmpty()) {
            throw new ServiceUnavailableException("no spdx license data found in the resource folder "
                    + LICENSE_DATA_FOLDER + ", run fetch-data.sh and rebuild this plugin");
        }

        LICENSE_NAMES = index;
        UNVERSIONED_NAMES = unversionedNames(namesToRegister, index);
        PROVENANCE_RECORD = provenance();
        LOG.info("indexed " + LICENSE_NAMES.size()
            + " names and identifiers of spdx licenses from the resource folder " + LICENSE_DATA_FOLDER
            + ", and " + UNVERSIONED_NAMES.size() + " names that do not say which version they mean");
    }


    /**
     * The unversioned names of the license list, each pointing at every version of the license it names.
     *
     * <p>A name is unversioned if taking a version qualifier off the end of a license name leaves it, and
     * it is not itself something the list knows: "GNU Lesser General Public License" is left over from
     * "GNU Lesser General Public License v3.0 only" and spdx has no license of that name, so it names the
     * family. "Apache License 2.0" is not, because what is left of it is a name in its own right.</p>
     *
     * @param names the name of every license and the resource its details are in, the deprecated
     *              duplicates already resolved away
     * @param known every name and identifier the list knows, which an unversioned name must not be
     */
    private Map<String,List<String>> unversionedNames(List<String[]> names, Map<String,String> known) {
        Map<String,Set<String>> current = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        Map<String,Set<String>> withdrawn = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (String[] entry : names) {
            String name = entry[0];
            String resource = entry[1];
            boolean isDeprecated = Boolean.parseBoolean(entry[2]);
            if (!resource.equals(known.get(name))) {
                // a deprecated duplicate: the name resolves to the current license, not to this one
                continue;
            }
            for (int space = name.indexOf(' '); space > 0; space = name.indexOf(' ', space + 1)) {
                String head = name.substring(0, space);
                String tail = name.substring(space + 1).trim();
                if (!known.containsKey(head) && VERSION_QUALIFIER.matcher(tail).matches()) {
                    Map<String,Set<String>> family = isDeprecated ? withdrawn : current;
                    family.computeIfAbsent(head, any -> new TreeSet<>()).add(resource);
                }
            }
        }
        // A version that is deprecated is left out where the family has versions that are not: spdx gave
        // a license a clearer id and kept the old one, and "GNU Free Documentation License v1.1" is the
        // deprecated GFDL-1.1 beside the current GFDL-1.1-only. A family that is deprecated throughout is
        // answered with as it is -- there is nothing else to answer with.
        Map<String,List<String>> unversioned = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        Set<String> families = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        families.addAll(current.keySet());
        families.addAll(withdrawn.keySet());
        for (String family : families) {
            Set<String> resources = current.get(family);
            if (resources == null || resources.isEmpty()) {
                resources = withdrawn.get(family);
            }
            unversioned.put(family, List.copyOf(resources));
        }
        return unversioned;
    }

    /**
     * Where the license data came from, read from {@value #PROVENANCE_RESOURCE}, which
     * fetch-data.sh writes when it fetches the list.
     *
     * @return the record, empty if the resource is missing or says nothing -- a provenance that cannot be
     *         read is left out of an answer rather than guessed at
     */
    private Map<String,Object> provenance() {
        Properties properties = new Properties();
        try (InputStream in = classLoader().getResourceAsStream(PROVENANCE_RESOURCE)) {
            if (in == null) {
                LOG.warn("no " + PROVENANCE_RESOURCE + " on the classpath, the license data is reported "
                        + "without a provenance -- run fetch-data.sh and rebuild this plugin");
                return Map.of();
            }
            properties.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        } catch (IOException cannotRead) {
            LOG.error("cannot read " + PROVENANCE_RESOURCE, cannotRead);
            return Map.of();
        }
        Map<String,Object> record = new LinkedHashMap<>();
        for (String field : PROVENANCE_FIELDS) {
            String value = text(properties.getProperty(field));
            if (value != null) {
                record.put(field, value);
            }
        }
        if (record.isEmpty()) {
            LOG.warn(PROVENANCE_RESOURCE + " names none of " + PROVENANCE_FIELDS);
            return Map.of();
        }
        LOG.info("the spdx license data is from " + record.get("release") + " of " + record.get("database")
                + ", commit " + record.get("commit"));
        return Collections.unmodifiableMap(record);
    }

    /**
     * An answer with the provenance of the license data appended to it. Everything this provider answers
     * goes through here: a reader is told which release of the license list the answer came from whether
     * it is one license or the candidates of an ambiguous name.
     */
    private Map<String,Object> withProvenance(Map<String,Object> answer) {
        if (PROVENANCE_RECORD.isEmpty()) {
            return answer;
        }
        answer.put(PROVENANCE, PROVENANCE_RECORD);
        return answer;
    }

    private Map<String,Object> getLicenseData(String path) {
        if (path == null) {
            return null;
        }
        try (InputStream in = classLoader().getResourceAsStream(path)) {
            if (in == null) {
                LOG.warn("no such resource: " + path);
                return null;
            }
            Map<String,Object> license = JSON.readValue(in, LICENSE_RECORD);
            NOT_RETURNED.forEach(license::remove);
            return license;
        } catch (IOException cannotRead) {
            LOG.error("cannot read the spdx license data in " + path, cannotRead);
            return null;
        }
    }

    /**
     * The resource paths of the license details, e.g. <code>licensedata/AGPL-1.0.json</code>.
     *
     * <p>A folder on the classpath cannot simply be listed, so the folder is resolved to a
     * {@link Path} first: to a directory when this plugin runs from a build directory, and to an entry of
     * a zip file system when it runs from the jar it is packaged in, which is how it is deployed.</p>
     *
     * @throws ServiceUnavailableException if the folder is missing or cannot be read -- without it this
     *         provider has nothing to answer with
     */
    private List<String> licenseResources() throws ServiceUnavailableException {
        URL folder = classLoader().getResource(LICENSE_DATA_FOLDER);
        if (folder == null) {
            throw new ServiceUnavailableException("the resource folder " + LICENSE_DATA_FOLDER
                    + " is not on the classpath, run fetch-data.sh and rebuild this plugin");
        }
        FileSystem opened = null;
        try {
            URI uri = folder.toURI();
            Path path;
            if ("jar".equals(uri.getScheme())) {
                FileSystem jar;
                try {
                    // another service may already have this jar open, in which case it is not ours to close
                    jar = FileSystems.getFileSystem(uri);
                } catch (FileSystemNotFoundException notOpenYet) {
                    jar = opened = FileSystems.newFileSystem(uri, Map.of());
                }
                path = jar.getPath("/" + LICENSE_DATA_FOLDER);
            } else {
                path = Path.of(uri);
            }
            try (Stream<Path> files = Files.list(path)) {
                return files
                        .filter(Files::isRegularFile)
                        .map(file -> file.getFileName().toString())
                        .filter(name -> name.endsWith(JSON_SUFFIX))
                        .sorted()
                        .map(name -> LICENSE_DATA_FOLDER + "/" + name)
                        .toList();
            }
        } catch (URISyntaxException | IOException cannotRead) {
            throw new ServiceUnavailableException("cannot read the resource folder " + LICENSE_DATA_FOLDER,
                    cannotRead);
        } finally {
            if (opened != null) {
                try {
                    opened.close();
                } catch (IOException ignored) {
                    // the index is built, nothing else reads through this file system
                }
            }
        }
    }

    /**
     * A value with its surrounding parentheses and quotes taken off, repeatedly: <code>"(MIT)"</code> is
     * <code>MIT</code>. Only what encloses the whole value is removed, so the parentheses inside
     * <code>BSD 3-Clause "New" or "Revised" License (BSD-3-Clause)</code> stay where they are.
     */
    private static String unwrap(String value) {
        String result = value == null ? "" : value.trim();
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
        int depth = 0;
        for (int i = 0; i < value.length() - 1; i++) {
            if (value.charAt(i) == open) {
                depth++;
            } else if (value.charAt(i) == close) {
                depth--;
                if (depth == 0) {
                    // closed before the end, so the last character closes something else
                    return false;
                }
            }
        }
        return true;
    }

    /** The value of a field of a license record, null if it is missing, not a string, or blank. */
    private static String text(Object value) {
        if (value instanceof String string && !string.isBlank()) {
            return string.trim();
        }
        return null;
    }

    private ClassLoader classLoader() {
        ClassLoader classLoader = getClass().getClassLoader();
        return classLoader == null ? ClassLoader.getSystemClassLoader() : classLoader;
    }

    @Override
    public String id() {
        return SpdxLicenseInfoProvider.class.getName();
    }

    /**
     * What is known about a license.
     *
     * <p>One of three answers, each of which ends with the provenance of the license data: the details of
     * the license, where the id names one; a {@link #NOTE} and the {@link #CANDIDATES} it could be, where
     * the id names a family without saying which version; and a {@link #STATUS} of {@link #UNMATCHED},
     * where the spdx license list has nothing of that name. The last is an answer rather than a silence,
     * because a license the list does not know is worth reporting -- and the provenance says which release
     * of the list was looked in.</p>
     *
     * @throws IllegalArgumentException if no id was given at all, which is a caller that asked nothing
     */
    @Override
    public Map<String, Object> data(String licenseId) throws ServiceUnavailableException {

        LOG.info("Requesting license details for: " + licenseId);

        available();
        if (licenseId == null || licenseId.trim().isEmpty()) {
            throw new IllegalArgumentException("the id of a license must not be empty");
        }
        String id = licenseId.trim();
        // The id of a license node is normally a short name, but a document writes the license field in
        // parentheses or in quotes often enough -- "(Apache-2.0)" -- that the wrapping is taken off and
        // tried as well. Only the wrapping: an expression is read before a license node is made of it,
        // and reading one is not this plugin's business.
        List<String> candidates = new ArrayList<>(2);
        candidates.add(id);
        String unwrapped = unwrap(id);
        if (!unwrapped.isEmpty() && !unwrapped.equals(id)) {
            candidates.add(unwrapped);
        }

        for (String candidate : candidates) {
            String resource = LICENSE_NAMES.get(candidate);
            if (resource == null) {
                continue;
            }
            Map<String,Object> data = getLicenseData(resource);
            if (data == null) {
                throw new ServiceUnavailableException("the spdx license data in " + resource
                        + " cannot be read");
            }
            return withProvenance(data);
        }
        // a name that does not say which version of the license it means, e.g. "GNU Lesser General
        // Public License" -- answer with every version of it rather than with nothing
        for (String candidate : candidates) {
            List<String> versions = UNVERSIONED_NAMES.get(candidate);
            if (versions == null) {
                continue;
            }
            List<Map<String,Object>> matching = new ArrayList<>();
            for (String version : versions) {
                Map<String,Object> data = getLicenseData(version);
                if (data != null) {
                    matching.add(data);
                }
            }
            if (matching.isEmpty()) {
                continue;
            }
            if (matching.size() == 1) {
                // only one license of the list is named this, so the document left nothing open after
                // all: it is answered with like any other license
                return withProvenance(matching.get(0));
            }
            // more than one license is named this, so the document did not say which it means. The
            // answer says so first, and offers the licenses it could be.
            Map<String,Object> answer = new LinkedHashMap<>();
            answer.put(NOTE, "the license name \"" + candidate + "\" is ambiguous: it does not say which "
                    + "version is meant, and " + matching.size() + " licenses of the spdx license list "
                    + "match it. They are offered as candidates, in the order spdx lists them.");
            answer.put(CANDIDATES, matching);
            answer.put(MATCHED_NAME, candidate);
            return withProvenance(answer);
        }
        // Not a name spdx knows. That is worth saying rather than staying silent: a component under a
        // license the list does not have is a thing to know about a component, and the reader is told
        // which release of the list was looked in -- so "not found here" is dated and reproducible too.
        LOG.debug("no license of the spdx license list is named " + licenseId);
        Map<String,Object> unmatched = new LinkedHashMap<>();
        unmatched.put(STATUS, UNMATCHED);
        return withProvenance(unmatched);
    }

    @Override
    public void available() throws ServiceUnavailableException {
        // the data is on the classpath, so it is always available -- but only once init has read it
        if (LICENSE_NAMES.isEmpty()) {
            throw new ServiceUnavailableException("this service has not been initialised");
        }
    }

    @Override
    public final String about() {
        return "License details sourced from the spdx software license database: https://github.com/spdx/license-list-data";
    }

    @Override
    public String name() {
        return "License details sourced from the spdx software license database";
    }
}
