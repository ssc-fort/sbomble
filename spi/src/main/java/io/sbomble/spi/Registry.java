/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.util.Optional;

/**
 * The services a service may use, looked up by id and handed over in
 * {@link Service#resolved(Registry)}. Ask only for what {@link Service#getDependencies()} declared.
 *
 * @author jens dietrich
 */
public interface Registry {

    /**
     * The component data provider with this id.
     *
     * @param id the id of the service, as {@link Service#id()} gives it
     * @return the provider, empty if no component data provider reports that id
     */
    Optional<ComponentDataProvider> componentData(String id);

    /**
     * The vulnerability data provider with this id.
     *
     * @param id the id of the service, as {@link Service#id()} gives it
     * @return the provider, empty if no vulnerability data provider reports that id. Empty by default,
     *         for a registry that holds no vulnerability data providers
     */
    default Optional<VulnerabilityDataProvider> vulnerabilityData(String id) {
        return Optional.empty();
    }
}
