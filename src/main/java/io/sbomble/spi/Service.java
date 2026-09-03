package io.sbomble.spi;

/**
 * Abstract interface for pluggable services.
 * @author jens dietrich
 */
public interface Service {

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

}
