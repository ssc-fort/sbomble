/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

/**
 * Thrown by the API if a request needs an SBOM but the server is in the empty state.
 *
 * <p>The server has exactly two states: no SBOM is loaded, or one SBOM is loaded. This exception
 * distinguishes "there is no SBOM to look at" from "this SBOM has no such node"
 * ({@link NotFoundException}) -- both are answered with 404, but a client can tell them apart.</p>
 *
 * @author jens dietrich
 */
public class NoSbomException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public NoSbomException() {
        super("no SBOM is loaded, import one with POST /sbom");
    }
}
