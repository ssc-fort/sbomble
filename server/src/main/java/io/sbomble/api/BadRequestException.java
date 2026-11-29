/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

/**
 * Thrown by the API if a request is not well formed, results in a 400 response. The request is what is
 * wrong, so there is nothing for a client to retry until it sends something else.
 *
 * @author jens dietrich
 */
public class BadRequestException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public BadRequestException(String message) {
        super(message);
    }
}
