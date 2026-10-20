/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.corpus;

import java.util.Optional;

/** A standard a document is written in, and the token that stands for it in a corpus file name. */
public enum Standard {

    CYCLONE_DX("cdx"),
    SPDX("spdx");

    private final String token;

    Standard(String token) {
        this.token = token;
    }

    public String token() {
        return token;
    }

    /** The standard the token stands for, or empty if it stands for none of them. */
    public static Optional<Standard> fromToken(String token) {
        for (Standard standard : values()) {
            if (standard.token.equals(token)) {
                return Optional.of(standard);
            }
        }
        return Optional.empty();
    }
}
