package io.sbomble.spi;

import java.util.Map;

/**
 * Describes an interface to provide details for a node in the SBOM, such as a component, licence or vulnerability.
 * @author jens dietrich
 */
public interface DataProvider extends Service {

    /**
     * Provide details for some node in an SBOM
     * @param componentOrLicenseOrVulnerabilityId - a purl, CVE, advisory or simlar
     * @return a nested map, this can be directly translated into JSON. The return type is aligned with io.sbomble.API APIS like component, vulnerability and license
     * @throws ServiceUnavailableException if the service is not available
     * @throws IllegalArgumentException if the id format is not as expected, or no node for this id exists
     */
   Map<String,Object> data(String componentOrLicenseOrVulnerabilityId) throws ServiceUnavailableException  ;



}



