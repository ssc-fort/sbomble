/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

/**
 * The SBOM formats sbomble can detect.
 *
 * @author jens dietrich
 */
public enum SbomFormat {

    CYCLONEDX_JSON("CycloneDX", "json"),
    CYCLONEDX_XML("CycloneDX", "xml"),
    SPDX_JSON("SPDX", "json"),
    SPDX_TAG_VALUE("SPDX", "tag-value"),
    UNKNOWN("unknown", "unknown");

    private final String format;
    private final String encoding;

    SbomFormat(String format, String encoding) {
        this.format = format;
        this.encoding = encoding;
    }

    /** The name of the format, e.g. "CycloneDX". */
    public String getFormat() {
        return format;
    }

    /** The serialisation used, e.g. "json". */
    public String getEncoding() {
        return encoding;
    }
}
