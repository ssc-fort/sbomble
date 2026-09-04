package io.sbomble.spi.foo;

import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.LicenseDataProvider;
import io.sbomble.spi.ServiceUnavailableException;

import java.util.Map;

public class DummyLicenseDataProvider implements LicenseDataProvider {

    @Override
    public Map<String, Object> data(String componentOrLicenseOrVulnerabilityId) throws ServiceUnavailableException {
        return Map.of("foo", "bar");
    }

    @Override
    public void available() throws ServiceUnavailableException {
        // always available
    }

    @Override
    public String about() {
        return "dummy provider for additional information for licenses";
    }

    @Override
    public String name() {
        return "dummy information provider for licenses";
    }

    @Override
    public String id() {
        return "dummy-lic";
    }
}
