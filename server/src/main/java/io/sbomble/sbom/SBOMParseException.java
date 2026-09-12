/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

/**
 * Thrown if an SBOM document cannot be parsed, or is in a format that is not supported.
 *
 * @author jens dietrich
 */
public class SBOMParseException extends Exception {

    private static final long serialVersionUID = 1L;

    public SBOMParseException(String message) {
        super(message);
    }

    public SBOMParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
