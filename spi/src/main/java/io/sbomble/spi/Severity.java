/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

/**
 * How much a finding matters, as the analysis that made it judges.
 *
 * <p>The server does not check a severity or act on it. It is reported to the client, and the client
 * decides what to do with it.</p>
 *
 * @author jens dietrich
 */
public enum Severity {
    INFO,
    WARN,
    ERROR
}
