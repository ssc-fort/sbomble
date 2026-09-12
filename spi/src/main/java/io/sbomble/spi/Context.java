/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.nio.file.Path;
import java.util.Optional;

/**
 * What the server offers a service, handed to it once in {@link Service#init(Context)}.
 *
 * <p>A service is constructed by the java service loader, so it cannot be given anything through a
 * constructor. This is how it is given what it needs instead, and it is deliberately narrow: settings, the
 * document that is loaded, and somewhere to write. Everything here is part of the SPI, so a service can be
 * built against the SPI alone -- it does not have to compile against the domain model of the server, or
 * against the server itself.</p>
 *
 * <p>A context belongs to one service: {@link #setting(String)} resolves the settings of that service and
 * of no other, and {@link #workingDirectory()} is that service's own directory. Keep the context, it stays
 * valid for as long as the service does; do not share it with another service.</p>
 *
 * <p>Everything a context answers is what is true when it is asked, not what was true when the service
 * was initialised. A service is asked about a node while a document may be being imported on another
 * thread, so {@link #document()} answers with a snapshot rather than something that changes underfoot.</p>
 *
 * @author jens dietrich
 */
public interface Context {

    /**
     * A setting for this service, from the configuration of the server. A service declaring the id
     * <code>osv</code> reads its API key as <code>setting("apiKey")</code>, which the server resolves as
     * the property <code>sbomble.service.osv.apiKey</code> -- so it can be set in
     * <code>application.properties</code>, as <code>-Dsbomble.service.osv.apiKey=...</code>, or from the
     * environment as <code>SBOMBLE_SERVICE_OSV_APIKEY</code>.
     *
     * @param key the name of the setting, without the prefix
     * @return the value, empty if it is not configured
     */
    Optional<String> setting(String key);

    /**
     * The SBOM document that is loaded, empty while the server has none.
     *
     * <p>A service is not told when a document is imported: ask when you need it. What comes back is the
     * document that is loaded at that moment, and a service that caches anything derived from it should
     * key that cache by the document, which is what {@link Document#name()} and the content are for.</p>
     */
    Optional<Document> document();

    /**
     * A directory this service may write to, e.g. to cache what it fetched. It belongs to this service
     * alone and is created when it is first asked for.
     *
     * @throws ServiceUnavailableException if the directory cannot be created -- a service that needs to
     *         write and cannot is not usable, and should say so from {@link Service#available()}
     */
    Path workingDirectory() throws ServiceUnavailableException;
}
