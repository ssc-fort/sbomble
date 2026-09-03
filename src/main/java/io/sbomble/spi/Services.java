package io.sbomble.spi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.ServiceLoader;

/**
 * Central class to initialise and query services.
 * @author jens dietrich
 */
public final class Services {

    public static final Logger LOGGER = LoggerFactory.getLogger(Services.class);

    public static final List<LicenseDataProvider> LicenseServiceProviders = ServiceLoader.load(LicenseDataProvider.class)
        .stream()
        .map(ServiceLoader.Provider::get) // Instantiates the service
        .filter(Services::isAvailable)
        .toList();

    public static final List<ComponentDataProvider> ComponentServiceProviders = ServiceLoader.load(ComponentDataProvider.class)
        .stream()
        .map(ServiceLoader.Provider::get) // Instantiates the service
        .filter(Services::isAvailable)
        .toList();

    public static final List<VulnerabilityDataProvider> VulnerabilityDataProviders = ServiceLoader.load(VulnerabilityDataProvider.class)
        .stream()
        .map(ServiceLoader.Provider::get) // Instantiates the service
        .filter(Services::isAvailable)
        .toList();

    private static boolean isAvailable(Service service) {
        try {
            service.available();
            return true;
        }
        catch (ServiceUnavailableException e) {
            LOGGER.warn("service " + service.id() + " is unavailable: " + e.getMessage());
            return false;
        }
    }

    static {
        LOGGER.info("License services loaded:");
    }
}
