package io.sbomble.spi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.ServiceLoader;

/**
 * Central class to initialise and query services.
 *
 * <p>Services are acquired through the java service loader, once, when this class is initialised. A
 * service is only kept if it says it is available at that point: a provider that has no API key or that
 * the user has no access to is dropped here and is not part of the server. A service that passes and
 * later fails is not dropped -- what it says then is reported where it was used, see
 * <code>io.sbomble.api.NodeProperties</code>.</p>
 *
 * @author jens dietrich
 */
public final class Services {

    public static final Logger LOGGER = LoggerFactory.getLogger(Services.class);

    private static final List<LicenseDataProvider> LICENSE_DATA_PROVIDERS =
            load(LicenseDataProvider.class, "license");

    private static final List<ComponentDataProvider> COMPONENT_DATA_PROVIDERS =
            load(ComponentDataProvider.class, "component");

    private static final List<VulnerabilityDataProvider> VULNERABILITY_DATA_PROVIDERS =
            load(VulnerabilityDataProvider.class, "vulnerability");

    private Services() {}

    /** The component data providers that are loaded and were available, in the order they were found. */
    public static List<ComponentDataProvider> componentDataProviders() {
        return COMPONENT_DATA_PROVIDERS;
    }

    /** The license data providers that are loaded and were available. */
    public static List<LicenseDataProvider> licenseDataProviders() {
        return LICENSE_DATA_PROVIDERS;
    }

    /** The vulnerability data providers that are loaded and were available. */
    public static List<VulnerabilityDataProvider> vulnerabilityDataProviders() {
        return VULNERABILITY_DATA_PROVIDERS;
    }

    /**
     * The kind of node a data provider answers about: <code>component</code>, <code>license</code> or
     * <code>vulnerability</code>. This is what the provider is registered as, so a class that implements
     * more than one of the interfaces is reported for each of them.
     */
    public static List<String> kinds(DataProvider provider) {
        List<String> kinds = new ArrayList<>();
        if (COMPONENT_DATA_PROVIDERS.contains(provider)) {
            kinds.add("component");
        }
        if (LICENSE_DATA_PROVIDERS.contains(provider)) {
            kinds.add("license");
        }
        if (VULNERABILITY_DATA_PROVIDERS.contains(provider)) {
            kinds.add("vulnerability");
        }
        return kinds;
    }

    /** All data providers that are loaded, each of them once. */
    public static List<DataProvider> dataProviders() {
        List<DataProvider> all = new ArrayList<>();
        for (DataProvider provider : COMPONENT_DATA_PROVIDERS) {
            all.add(provider);
        }
        for (DataProvider provider : LICENSE_DATA_PROVIDERS) {
            if (!all.contains(provider)) {
                all.add(provider);
            }
        }
        for (DataProvider provider : VULNERABILITY_DATA_PROVIDERS) {
            if (!all.contains(provider)) {
                all.add(provider);
            }
        }
        return Collections.unmodifiableList(all);
    }

    private static <T extends Service> List<T> load(Class<T> type, String kind) {
        List<T> services = new ArrayList<>();
        for (T service : ServiceLoader.load(type)) {
            if (isAvailable(service)) {
                LOGGER.info("{} data provider loaded: {} ({})", kind, service.id(),
                        service.getClass().getName());
                services.add(service);
            }
        }
        if (services.isEmpty()) {
            LOGGER.warn("no {} data provider is available", kind);
        }
        return Collections.unmodifiableList(services);
    }

    private static boolean isAvailable(Service service) {
        try {
            service.available();
            return true;
        }
        catch (ServiceUnavailableException e) {
            LOGGER.warn("service " + service.id() + " is unavailable and will not be used: "
                    + e.getMessage());
            return false;
        }
    }
}
