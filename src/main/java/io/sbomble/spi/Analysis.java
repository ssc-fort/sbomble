package io.sbomble.spi;

import java.util.Map;
import java.util.Set;

/**
 * Analyses an SBOM.
 * @author jens dietrich
 */
public interface Analysis {

    /**
     * Data structure for analysis results.
     * @param description - a document describing analysis results
     * @param nodes - the ids of the nodes effected (e.g. vulnerable or upgradable components, restrictive licenses)
     */
    record Result(String description,Set<String> nodes) {} ;

    /**
     * Analyses an SBOM.
     * @param arguments analyses arguments, such as a threshold for CVE severity
     * @return  the analysis results
     * @throws ServiceUnavailableException if the service is not available
     */
    Result analyse(Map<String,String> arguments) throws ServiceUnavailableException ;


    /**
     * Check service for availability *before* actually using it.
     * The service can still become unavailable later while using it, so data also throws the exception.
     * @throws ServiceUnavailableException if the service is not available
     */
    void available() throws ServiceUnavailableException;

}
