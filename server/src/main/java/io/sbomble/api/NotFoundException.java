/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

/**
 * Thrown by the API if a node addressed by a request does not exist, results in a 404 response.
 *
 * @author jens dietrich
 */
public class NotFoundException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String kind;
    private final String id;

    public NotFoundException(String kind, String id) {
        super("no " + kind + " with the id " + id);
        this.kind = kind;
        this.id = id;
    }

    public String getKind() {
        return kind;
    }

    public String getId() {
        return id;
    }
}
