package io.sbomble.spi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.function.Predicate;

/**
 * Abstract interface for pluggable services.
 * @author jens dietrich
 */
public interface Service {

    /**
     * Prepares this service for use. Called once, before {@link #available()} and before the service is
     * asked anything, with a context that belongs to this service alone.
     *
     * <p>This is where a service reads its settings, opens what it needs, and keeps the context for
     * later -- a service is constructed by the java service loader, so this is the only thing it is
     * given. A service that needs nothing does not have to implement it.</p>
     *
     * <p>A service that throws here is not loaded, and the server reports why. Throw rather than leave
     * the service half built: everything after this call assumes it worked.</p>
     *
     * @param context what the server offers this service, see {@link Context}
     * @throws ServiceUnavailableException if the service cannot be prepared, e.g. it is not configured
     */
    default void init(Context context) throws ServiceUnavailableException {}

    /**
     * Releases what this service holds. Called once, when the server shuts down, and only on a service
     * that was initialised. A service that holds nothing -- no client, no thread, no open file -- does
     * not have to implement it. It is not called on a service that failed to initialise, and anything it
     * throws is logged and otherwise ignored: shutdown carries on.
     */
    default void close() {}

    /**
     * Check service for availability *before* actually using it.
     * The service can still become unavailable later while using it, so data also throws the exception.
     * @throws ServiceUnavailableException if the service is not available
     */
    void available() throws ServiceUnavailableException;

    /**
     * Provides a description of this data provider.
     * @return
     */
    String about();

    /**
     * A short name, suitable to be used as a cetegory in UIs.
     * @return
     */
    String name();

    /**
     * Provides a unique id of this data provider.
     * By default the class name is used, assuming that this is a singleton with the sole instance of each implementation class acquired through the java service loader.
     * @return
     */
    default String id() {
        return this.getClass().getName();
    }

    /**
     * The version of this service. A service another one depends on states its own version, so that the
     * dependency can be constrained to the versions it is known to work with.
     *
     * @return the version, 1.0.0 unless the service states one
     */
    default Version getVersion() {
        return new Version(1, 0, 0);
    }

    /**
     * The services this one needs, and the versions of each it works with. The keys are service ids as
     * {@link #id()} gives them, the values constraints on {@link #getVersion()} of the service with that
     * id. An analysis that reads what a data provider provides declares it here.
     *
     * <p>A service whose dependencies are not satisfied is not offered to the server: the registry
     * leaves it out rather than letting it run against something that is not there.</p>
     *
     * @return the dependencies, empty unless the service declares any
     */
    default Map<String,Predicate<Version>> getDependencies() {
        return Map.of();
    }

    /**
     * The services this one may use, handed over once every service has been loaded. A service that
     * declared a dependency in {@link #getDependencies()} keeps what it needs here.
     *
     * <p>It cannot be done in {@link #init(Context)}, which runs while the services are still being
     * loaded: which of them are kept is not known until every declaration has been checked. Called
     * once, on a service that is in use. A service that throws here is logged and kept.</p>
     *
     * @param registry the services, by id
     */
    default void resolved(Registry registry) {}

    /**
     * Allow plugins to use the central logging system through this factory.
     * @param name
     * @return
     */
    default Logger getLogger(String name) {
        return LoggerFactory.getLogger(name);
    }

    /**
     * Allow plugins to use the central logging system through this factory.
     * @param clazz
     * @return
     */
    default Logger getLogger(Class clazz) {
        return LoggerFactory.getLogger(clazz);
    }

}
