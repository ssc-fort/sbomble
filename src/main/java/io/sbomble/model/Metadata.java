/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What an SBOM document says about itself: the format and the version of the format it conforms to, and
 * everything else the document records at document level -- the <code>metadata</code> object and the tools
 * of a CycloneDX document, the <code>creationInfo</code> of an SPDX document, and so on.
 *
 * <p>The formats differ here, and they keep changing between versions, so this part of the domain model is
 * deliberately generic: the entries are the JSON of the document, converted to plain maps, lists and
 * values, with the order of the document retained. Only the two things every format has -- the name of the
 * format and its version -- are modelled explicitly.</p>
 *
 * <p>The parts of a document that <em>are</em> represented in the domain model are not repeated here: the
 * components, the dependency relationships, the vulnerabilities and the licenses, and the root component
 * of a CycloneDX document (<code>metadata.component</code>).</p>
 *
 * <p>{@link #flatten()} turns the entries into a flat table for display: nested objects become dotted
 * keys, and the elements of an array are numbered from 1, so
 * <code>metadata.tools.components.1.bom-ref</code> addresses the bom-ref of the first tool.</p>
 *
 * @author jens dietrich
 */
public class Metadata {

    /** The key under which {@link #flatten()} reports the format. */
    public static final String FORMAT = "format";
    /** The key under which {@link #flatten()} reports the version of the format. */
    public static final String FORMAT_VERSION = "formatVersion";

    /** the versions of CycloneDX whose specification is published under cyclonedx.org/docs */
    private static final Set<String> CYCLONEDX_VERSIONS = new LinkedHashSet<>(Arrays.asList(
            "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"));

    /** the published SPDX specifications, by the version an SPDX document declares */
    private static final Map<String,String> SPDX_SPECIFICATIONS = new LinkedHashMap<>();

    /** an SPDX creator is "Tool: name-version", the version starts with a digit */
    private static final Pattern SPDX_TOOL = Pattern.compile("^(.*?)-([0-9][^-]*)$");

    /**
     * The home pages of the tools that commonly produce or enrich an SBOM, so that a reader can look up
     * what made the document they are looking at. Keyed by the name in lower case; a tool that is not in
     * here simply has no link. One line per tool to extend.
     */
    private static final Map<String,String> TOOL_HOME_PAGES = new LinkedHashMap<>();

    static {
        SPDX_SPECIFICATIONS.put("SPDX-2.2", "https://spdx.github.io/spdx-spec/v2.2.2/");
        SPDX_SPECIFICATIONS.put("SPDX-2.3", "https://spdx.github.io/spdx-spec/v2.3/");
        SPDX_SPECIFICATIONS.put("SPDX-3.0", "https://spdx.github.io/spdx-spec/v3.0/");

        TOOL_HOME_PAGES.put("cdxgen", "https://github.com/CycloneDX/cdxgen");
        TOOL_HOME_PAGES.put("syft", "https://github.com/anchore/syft");
        TOOL_HOME_PAGES.put("grype", "https://github.com/anchore/grype");
        TOOL_HOME_PAGES.put("trivy", "https://github.com/aquasecurity/trivy");
        TOOL_HOME_PAGES.put("bomber", "https://github.com/devops-kung-fu/bomber");
        TOOL_HOME_PAGES.put("parlay", "https://github.com/snyk/parlay");
    }

    /**
     * A tool that produced or enriched the document: its name, the version the document records, and its
     * home page where sbomble knows the tool.
     */
    public static final class Tool {

        private final String name;
        private final String version;

        Tool(String name, String version) {
            this.name = name;
            // a document that records the version as "unknown" says no more than one that omits it
            this.version = isUnknown(version) ? null : version.trim();
        }

        private static boolean isUnknown(String version) {
            return version == null || version.trim().isEmpty()
                   || "unknown".equalsIgnoreCase(version.trim());
        }

        public String getName() {
            return name;
        }

        /** The version the document records, null if it does not record one, or records it as unknown. */
        public String getVersion() {
            return version;
        }

        /** The home page of this tool, null if it is not one of the tools sbomble knows. */
        public String getHomePage() {
            return name == null ? null : TOOL_HOME_PAGES.get(name.trim().toLowerCase(Locale.ROOT));
        }

        @Override
        public String toString() {
            return version == null ? name : name + " " + version;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof Tool)) {
                return false;
            }
            Tool tool = (Tool) other;
            return java.util.Objects.equals(name, tool.name) && java.util.Objects.equals(version, tool.version);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(name, version);
        }
    }

    private final String format;
    private final String formatVersion;
    private final Map<String,Object> entries = new LinkedHashMap<>();

    /**
     * @param format the name of the format, e.g. "CycloneDX" or "SPDX"
     * @param formatVersion the version of the format, e.g. "1.6" or "SPDX-2.3"
     */
    public Metadata(String format, String formatVersion) {
        this.format = format;
        this.formatVersion = formatVersion;
    }

    public String getFormat() {
        return format;
    }

    public String getFormatVersion() {
        return formatVersion;
    }

    /** The document level information, as plain maps, lists and values, in the order of the document. */
    public Map<String,Object> getEntries() {
        return Collections.unmodifiableMap(entries);
    }

    /** Records an entry. Null values and null or blank keys are ignored. */
    public void set(String key, Object value) {
        if (key == null || key.trim().isEmpty() || value == null) {
            return;
        }
        entries.put(key, value);
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * The value at a path through the nested entries, null if there is nothing there:
     * <code>get("metadata", "timestamp")</code>.
     */
    public Object get(String... path) {
        Object value = entries;
        for (String step : path) {
            if (!(value instanceof Map)) {
                return null;
            }
            value = ((Map<?,?>) value).get(step);
        }
        return value == entries ? null : value;
    }

    /**
     * The URL of the specification this document conforms to, null if it is not known -- which is what a
     * version of a format that was released after this build looks like.
     */
    public String getSpecificationUrl() {
        if ("CycloneDX".equals(format) && CYCLONEDX_VERSIONS.contains(formatVersion)) {
            // the JSON schema documentation: an XML document is imported through the same model
            return "https://cyclonedx.org/docs/" + formatVersion + "/json/";
        }
        if ("SPDX".equals(format)) {
            return SPDX_SPECIFICATIONS.get(formatVersion);
        }
        return null;
    }

    /**
     * The time the document records as its creation time, as it is written in the document (CycloneDX:
     * <code>metadata.timestamp</code>, SPDX: <code>creationInfo.created</code>). Null if the document does
     * not record one.
     */
    public String getCreated() {
        Object created = get("metadata", "timestamp");
        if (created == null) {
            created = get("creationInfo", "created");
        }
        return created == null ? null : String.valueOf(created);
    }

    /**
     * The tools that produced the document, in the order of the document.
     *
     * <p>Covers the two shapes CycloneDX uses -- <code>metadata.tools.components</code> and
     * <code>metadata.tools.services</code> since 1.5, an array of tools before that -- and the SPDX
     * <code>creationInfo.creators</code> entries that name a tool. SPDX creators that are people or
     * organisations are not tools and are left out.</p>
     */
    public List<Tool> getTools() {
        List<Tool> tools = new ArrayList<>();
        Object cycloneDXTools = get("metadata", "tools");
        if (cycloneDXTools instanceof Map) {
            addTools(((Map<?,?>) cycloneDXTools).get("components"), tools);
            addTools(((Map<?,?>) cycloneDXTools).get("services"), tools);
        } else if (cycloneDXTools instanceof List) {
            // CycloneDX 1.4 and earlier: metadata.tools is an array of {vendor, name, version}
            addTools(cycloneDXTools, tools);
        }
        Object creators = get("creationInfo", "creators");
        if (creators instanceof List) {
            for (Object creator : (List<?>) creators) {
                Tool tool = spdxTool(creator);
                if (tool != null) {
                    tools.add(tool);
                }
            }
        }
        return tools;
    }

    private static void addTools(Object value, List<Tool> tools) {
        if (!(value instanceof List)) {
            return;
        }
        for (Object element : (List<?>) value) {
            if (!(element instanceof Map)) {
                continue;
            }
            Map<?,?> tool = (Map<?,?>) element;
            Object name = tool.get("name");
            if (name == null) {
                continue;
            }
            Object version = tool.get("version");
            tools.add(new Tool(String.valueOf(name), version == null ? null : String.valueOf(version)));
        }
    }

    /** "Tool: sbom4python-0.12.6" becomes the tool sbom4python 0.12.6; people and organisations are skipped. */
    private static Tool spdxTool(Object creator) {
        if (creator == null) {
            return null;
        }
        String value = String.valueOf(creator).trim();
        if (!value.regionMatches(true, 0, "Tool:", 0, 5)) {
            return null;
        }
        String tool = value.substring(5).trim();
        if (tool.isEmpty()) {
            return null;
        }
        Matcher matcher = SPDX_TOOL.matcher(tool);
        return matcher.matches() ? new Tool(matcher.group(1), matcher.group(2)) : new Tool(tool, null);
    }

    /**
     * The metadata as a flat table: the format, the version of the format, and one entry per value in the
     * document, keyed by its path.
     *
     * <p>Nested objects contribute dotted keys (<code>metadata.timestamp</code>), and the elements of an
     * array are numbered from 1 (<code>metadata.tools.components.1.bom-ref</code>). Empty objects and
     * empty arrays carry no value and are not reported. The order of the document is retained.</p>
     */
    public Map<String,Object> flatten() {
        Map<String,Object> flat = new LinkedHashMap<>();
        if (format != null) {
            flat.put(FORMAT, format);
        }
        if (formatVersion != null) {
            flat.put(FORMAT_VERSION, formatVersion);
        }
        for (Map.Entry<String,Object> entry : entries.entrySet()) {
            flatten(entry.getKey(), entry.getValue(), flat);
        }
        return flat;
    }

    private static void flatten(String key, Object value, Map<String,Object> flat) {
        if (value instanceof Map) {
            for (Map.Entry<?,?> entry : ((Map<?,?>) value).entrySet()) {
                flatten(key + "." + entry.getKey(), entry.getValue(), flat);
            }
        } else if (value instanceof List) {
            List<?> list = (List<?>) value;
            for (int i = 0; i < list.size(); i++) {
                // the elements of an array are numbered from 1
                flatten(key + "." + (i + 1), list.get(i), flat);
            }
        } else if (value != null) {
            flat.put(key, value);
        }
    }
}
