package io.sbomble.spi;

import java.util.Map;

/**
 * Describes an interface to provide details for a node in the SBOM, such as a component, licence or vulnerability.
 * @author jens dietrich
 */
public interface DataProvider {

    /**
     * Check service for availability *before* actually using it.
     * The service can still become unavailable later while using it, so data also throws the exception.
     * @throws ServiceUnavailableException if the service is not available
     */
    void available() throws ServiceUnavailableException;

    /**
     * Provide details for some node in an SBOM
     * @param componentOrLicenseOrVulnerabilityId - a purl, CVE, advisory or simlar
     * @return a nested map, this can be directly translated into JSON. The return type is aligned with io.sbomble.API APIS like component, vulnerability and license
     * @throws ServiceUnavailableException if the service is not available
     * @throws IllegalArgumentException if the id format is not as expected, or no node for this id exists
     */
   Map<String,Object> data(String componentOrLicenseOrVulnerabilityId) throws ServiceUnavailableException  ;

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



