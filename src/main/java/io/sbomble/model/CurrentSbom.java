/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.LinkedHashMap;

/**
 * The SBOM that is currently loaded, as a static holder.
 *
 * <p>Data providers are acquired through the java service loader, so they are instantiated with a
 * no-argument constructor and are not part of the object graph the server is wired from. The providers of
 * <code>io.sbomble.spi.sbom</code>, which answer from the document itself rather than from a backend,
 * still need the model. This holder is how they reach it: <code>io.sbomble.SbomService</code> publishes
 * the index of the document it loaded, and those providers read it.</p>
 *
 * <p>The holder is deliberately the only global of the server. It exists because the service loader
 * decides how a provider is constructed, and the SPI is not widened for the sake of the providers that
 * happen to run in this process. Everything else takes the model from the service.</p>
 *
 * <p>An index is always returned, an empty one while no document is loaded, so a provider never has to
 * handle a null. The field is volatile: an SBOM is loaded on the thread that handles the upload and read
 * on the threads that answer requests, which includes the threads data providers are called on.</p>
 *
 * @author jens dietrich
 */
public final class CurrentSbom {

    /** The index of an empty model, used while no document is loaded. */
    private static final Index EMPTY = new Index(
            new LinkedHashMap<String,Component>(),
            new LinkedHashMap<String,Vulnerability>(), new LinkedHashMap<String,License>(),
            new LinkedHashMap<String,java.util.List<DuplicatedComponent>>(),
            new LinkedHashMap<String,java.util.Set<String>>());

    private static volatile Index index = EMPTY;

    private CurrentSbom() {}

    /**
     * The index of the SBOM that is currently loaded. Never null: the index of an empty model is returned
     * while no document is loaded, and also when no server is running at all, which is the case when a
     * provider is used on its own.
     */
    public static Index get() {
        return index;
    }

    /** Publishes the index of the SBOM that has just been loaded. Called by the server. */
    public static void set(Index current) {
        index = current == null ? EMPTY : current;
    }
}
