/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * An SBOM document that was imported into the domain model. The document contributes nodes to the domain
 * model, has a root component -- the program the SBOM is for -- and carries the {@link Metadata} it
 * records about itself.
 *
 * @author jens dietrich
 */
public class Sbom extends Node {

    /** The property that carries the SHA-256 of the document, as lower case hex. */
    public static final String SHA256 = "sha256";

    /** The checksums a document can carry, in the order {@link #getHashes()} reports them. */
    private static final String[] ALGORITHMS = {SHA256};

    private final Metadata metadata;
    private final String source;
    private Component root;
    private final List<Component> importedComponents = new ArrayList<>();

    /**
     * @param id an id for this document, derived from the document namespace / serial number or the file name
     * @param format the SBOM format, e.g. "CycloneDX" or "SPDX"
     * @param specVersion the version of the SBOM specification the document conforms to
     * @param source where the document came from, typically a file name
     */
    public Sbom(String id, String format, String specVersion, String source) {
        super(id);
        this.metadata = new Metadata(format, specVersion);
        this.source = source;
    }

    /** What the document says about itself, see {@link Metadata}. */
    public Metadata getMetadata() {
        return metadata;
    }

    public String getFormat() {
        return metadata.getFormat();
    }

    public String getSpecVersion() {
        return metadata.getFormatVersion();
    }

    /** Where the document came from, typically a file name. */
    public String getSource() {
        return source;
    }

    /**
     * The checksums of the document this SBOM was imported from, as algorithm to value -- currently
     * <code>sha256</code>, computed over the bytes of the document as they were read, before anything was
     * parsed. This is what identifies the file: two documents that describe the same program still differ
     * here if a single byte of either differs.
     *
     * <p>The values are kept as properties of this SBOM, so a checksum is also part of what the document
     * carries; this view is what the <code>/hash</code> API answers with.</p>
     *
     * @return the checksums, in the order they are listed above, empty if none was computed
     */
    public Map<String,String> getHashes() {
        Map<String,String> hashes = new LinkedHashMap<>();
        for (String algorithm : ALGORITHMS) {
            String value = getStringProperty(algorithm);
            if (value != null && !value.trim().isEmpty()) {
                hashes.put(algorithm, value);
            }
        }
        return hashes;
    }

    /** The SHA-256 of the document, as lower case hex, null if it was not computed. */
    public String getSha256() {
        return getStringProperty(SHA256);
    }

    /**
     * A one line, plain text summary of what this document says about itself: the format and its version,
     * linked to the specification where that is known, the time the document was created, and the tools
     * that produced it, each linked to its home page where sbomble knows the tool.
     *
     * <p>Links are written in the markdown form <code>[text](url)</code>, see {@link #link(String,
     * String)}.</p>
     *
     * <p>The creation time is the one recorded in the document, in the time zone the document records it
     * in, written the way the given locale writes a date and a time -- pass the locale of the client so
     * that the reader sees it the way they are used to. A time the document records in a form that cannot
     * be parsed is reported unchanged rather than dropped.</p>
     *
     * <p>Examples, for the locales en-US and de-DE:</p>
     * <pre>
     * [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), created Aug 24, 2026, 8:27:58 PM UTC,
     *     tools: [cdxgen 12.8.4](https://github.com/CycloneDX/cdxgen),
     *            [grype 0.109.0](https://github.com/anchore/grype)
     * [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/), created 15.01.2026, 09:00:00 UTC,
     *     tools: sbomble-testdata 1.0
     * </pre>
     *
     * @param locale the locale the creation time is written for, {@link Locale#US} if null
     */
    public String getMetadataSummary(Locale locale) {
        Locale effective = locale == null ? Locale.US : locale;
        StringBuilder summary = new StringBuilder();
        summary.append(link(formatAndVersion(), metadata.getSpecificationUrl()));
        String created = metadata.getCreated();
        summary.append(", created ")
               .append(created == null ? "at a time this SBOM does not record" : time(created, effective));
        summary.append(", tools: ").append(tools());
        return summary.toString();
    }

    /**
     * A link, in the markdown form <code>[text](url)</code>: a reader of the plain text still sees where
     * the link goes, and a client can show the text as the link rather than the url. Text without a url
     * to link it to, and text that carries the brackets of the form itself, is returned unchanged.
     */
    private String link(String text, String url) {
        return url == null || text.indexOf(']') != -1 ? text : "[" + text + "](" + url + ")";
    }

    /**
     * The tools that produced the document. A tool sbomble knows is a link to its home page, a tool it
     * does not know is named on its own.
     */
    private String tools() {
        List<Metadata.Tool> tools = metadata.getTools();
        if (tools.isEmpty()) {
            return "none recorded";
        }
        List<String> written = new ArrayList<>();
        for (Metadata.Tool tool : tools) {
            written.add(link(tool.toString(), tool.getHomePage()));
        }
        return String.join(", ", written);
    }

    /** The format and its version, e.g. "CycloneDX 1.6" or "SPDX 2.3". */
    private String formatAndVersion() {
        String format = metadata.getFormat();
        String version = metadata.getFormatVersion();
        if (format == null) {
            return version == null ? "an SBOM in an unknown format" : version;
        }
        if (version == null) {
            return format;
        }
        // SPDX documents declare their version as "SPDX-2.3", the format name is not repeated
        String shortVersion = version.regionMatches(true, 0, format + "-", 0, format.length() + 1)
                ? version.substring(format.length() + 1) : version;
        return format + " " + shortVersion;
    }

    /**
     * Writes a time recorded in the document the way the locale writes a date and a time, to the second,
     * followed by the time zone the document recorded it in.
     */
    private String time(String recorded, Locale locale) {
        ZonedDateTime time = parse(recorded);
        if (time == null) {
            // the document records the time in a form this application cannot read, report it unchanged
            return recorded;
        }
        String written = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM).withLocale(locale)
                .format(time);
        // some locales separate the time from am/pm with a narrow no-break space, which does not survive
        // a copy and paste into a terminal: plain spaces throughout
        written = written.replace('\u202f', ' ').replace('\u00a0', ' ');
        return written + " " + zone(time.getZone());
    }

    /** The time zone of a time, as "UTC", "UTC+02:00" or the id of the zone. */
    private String zone(ZoneId zone) {
        if (zone instanceof ZoneOffset) {
            ZoneOffset offset = (ZoneOffset) zone;
            return offset.getTotalSeconds() == 0 ? "UTC" : "UTC" + offset.getId();
        }
        return zone.getId();
    }

    private ZonedDateTime parse(String recorded) {
        String value = recorded.trim();
        try {
            // a time with an offset: keep the offset the document recorded
            return OffsetDateTime.parse(value).toZonedDateTime();
        } catch (RuntimeException x) {
            // not an offset date time, try the other forms below
        }
        try {
            return Instant.parse(value).atZone(ZoneOffset.UTC);
        } catch (RuntimeException x) {
            // not an instant either
        }
        try {
            // a local time without a zone: the document does not say which zone it means, assume UTC
            return LocalDateTime.parse(value).atZone(ZoneOffset.UTC);
        } catch (RuntimeException x) {
            return null;
        }
    }

    public Component getRoot() {
        return root;
    }

    public void setRoot(Component root) {
        this.root = root;
    }

    /** All components imported from this document, including duplicates, in document order. */
    public List<Component> getImportedComponents() {
        return Collections.unmodifiableList(importedComponents);
    }

    public void addImportedComponent(Component component) {
        if (component != null) {
            importedComponents.add(component);
        }
    }
}
