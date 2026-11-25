/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The services this server has: the ones it ships with, and the ones it found.
 *
 * <p>Services that are not part of the server are acquired through the java service loader, so a service
 * is added by putting a jar with an implementation of one of the data provider interfaces, and a
 * <code>META-INF/services</code> entry naming it, on the classpath -- see the <em>Extensions</em> section
 * of the README for the directory the server reads them from. The services the server ships with are not
 * found that way: they are part of it, and are handed to {@link #load} by the server.</p>
 *
 * <p>A service is prepared with {@link Service#init(Context)} and then asked whether it is
 * {@link Service#available()}. It is kept only if both succeed. Everything that can go wrong doing that
 * is contained here, per service: a jar whose service file names a class it does not contain, a class
 * that cannot be instantiated, an implementation that throws from its constructor or from init. One bad
 * jar in the extensions directory costs its own services and nothing else -- which is the whole point of
 * doing this eagerly, at startup, where the log says what happened, rather than on the first request
 * where a reader would meet it as a failure.</p>
 *
 * @author jens dietrich
 */
public final class Services implements Registry {

    public static final Logger LOGGER = LoggerFactory.getLogger(Services.class);

    /** How many services may fail to load before the search for more of them is abandoned. */
    private static final int MAX_FAILURES = 100;

    private final List<ComponentDataProvider> componentDataProviders;
    private final List<LicenseDataProvider> licenseDataProviders;
    private final List<VulnerabilityDataProvider> vulnerabilityDataProviders;
    private final List<Analysis> analysisProviders;

    private Services(List<ComponentDataProvider> componentDataProviders,
                     List<LicenseDataProvider> licenseDataProviders,
                     List<VulnerabilityDataProvider> vulnerabilityDataProviders,
                     List<Analysis> analysisProviders) {
        this.componentDataProviders = Collections.unmodifiableList(componentDataProviders);
        this.licenseDataProviders = Collections.unmodifiableList(licenseDataProviders);
        this.vulnerabilityDataProviders = Collections.unmodifiableList(vulnerabilityDataProviders);
        this.analysisProviders = Collections.unmodifiableList(analysisProviders);
    }

    /**
     * Loads the services: the ones given, then the ones the service loader finds, each of them prepared
     * and asked whether it is available.
     *
     * @param contexts what a service is given in {@link Service#init(Context)}, by the id of the service
     * @param builtIn the services the server ships with, already constructed. They go first, so a
     *                document is described before anything an extension has to say about it.
     */
    public static Services load(Function<String,Context> contexts, List<? extends Service> builtIn) {
        List<ComponentDataProvider> components = new ArrayList<>();
        List<LicenseDataProvider> licenses = new ArrayList<>();
        List<VulnerabilityDataProvider> vulnerabilities = new ArrayList<>();
        List<Analysis> analyses = new ArrayList<>();
        List<Service> started = new ArrayList<>();
        for (Service service : builtIn) {
            if (start(service, contexts)) {
                sort(service, components, licenses, vulnerabilities, analyses);
                started.add(service);
            }
        }
        for (Service service : discover(ComponentDataProvider.class)) {
            if (start(service, contexts)) {
                components.add((ComponentDataProvider) service);
                started.add(service);
            }
        }
        for (Service service : discover(LicenseDataProvider.class)) {
            if (start(service, contexts)) {
                licenses.add((LicenseDataProvider) service);
                started.add(service);
            }
        }
        for (Service service : discover(VulnerabilityDataProvider.class)) {
            if (start(service, contexts)) {
                vulnerabilities.add((VulnerabilityDataProvider) service);
                started.add(service);
            }
        }
        for (Service service : discover(Analysis.class)) {
            if (start(service, contexts)) {
                analyses.add((Analysis) service);
                started.add(service);
            }
        }
        List<Service> usable = resolve(started);
        components.removeIf(service -> !contains(usable, service));
        licenses.removeIf(service -> !contains(usable, service));
        vulnerabilities.removeIf(service -> !contains(usable, service));
        analyses.removeIf(service -> !contains(usable, service));
        LOGGER.info("{} component, {} license and {} vulnerability data providers and {} analyses are "
                + "in use", Integer.valueOf(components.size()), Integer.valueOf(licenses.size()),
                Integer.valueOf(vulnerabilities.size()), Integer.valueOf(analyses.size()));
        Services loaded = new Services(components, licenses, vulnerabilities, analyses);
        // the services are in use from here, so this is where one can be told about the others: every
        // declaration has been checked, and what is kept is known
        for (Service service : usable) {
            try {
                service.resolved(loaded);
            }
            catch (RuntimeException | LinkageError x) {
                LOGGER.error("service " + id(service) + " (" + service.getClass().getName() + ") failed "
                        + "while it was given the services it depends on. It is still in use, and what "
                        + "it does without them is its own business", x);
            }
        }
        return loaded;
    }

    /**
     * The services whose dependencies are satisfied, out of the ones that started.
     *
     * <p>Dropping a service can leave another one depending on something that is no longer there, so this
     * is repeated until nothing more is dropped. A service that depends on a service that is itself
     * unusable is therefore unusable too, which a single pass would not catch.</p>
     */
    private static List<Service> resolve(List<Service> started) {
        List<Service> kept = new ArrayList<>(started);
        boolean dropped = true;
        while (dropped) {
            dropped = false;
            for (Iterator<Service> services = kept.iterator(); services.hasNext();) {
                Service service = services.next();
                String unsatisfied = unsatisfied(service, kept);
                if (unsatisfied != null) {
                    LOGGER.warn("service {} ({}) will not be used: {}", id(service),
                            service.getClass().getName(), unsatisfied);
                    services.remove();
                    dropped = true;
                    // it was initialised and may hold something, and nothing will offer it from here on,
                    // so it is released now rather than at shutdown
                    release(service);
                }
            }
        }
        return kept;
    }

    /**
     * Why the dependencies of a service are not satisfied by the given services, or null where they are.
     * A dependency is satisfied when a service with that id is there and its version passes the
     * constraint; a dependency declared without a constraint asks for the service in any version.
     */
    private static String unsatisfied(Service service, List<Service> kept) {
        Map<String,Predicate<Version>> dependencies;
        try {
            dependencies = service.getDependencies();
        }
        catch (RuntimeException | LinkageError x) {
            LOGGER.error("service " + id(service) + " failed while it was asked what it depends on", x);
            return "it could not say what it depends on";
        }
        if (dependencies == null) {
            return null;
        }
        for (Map.Entry<String,Predicate<Version>> dependency : dependencies.entrySet()) {
            Service other = byId(dependency.getKey(), kept);
            if (other == null) {
                return "it depends on the service " + dependency.getKey() + ", which is not available";
            }
            Predicate<Version> constraint = dependency.getValue();
            if (constraint == null) {
                continue;
            }
            Version version;
            try {
                version = other.getVersion();
            }
            catch (RuntimeException | LinkageError x) {
                LOGGER.error("service " + dependency.getKey() + " failed while it was asked for its "
                        + "version", x);
                return "the service " + dependency.getKey() + " it depends on could not say what version "
                        + "it is";
            }
            try {
                if (!constraint.test(version)) {
                    return "it depends on the service " + dependency.getKey() + " in a version that "
                            + version + " does not satisfy";
                }
            }
            catch (RuntimeException | LinkageError x) {
                LOGGER.error("the version constraint service " + id(service) + " declares on "
                        + dependency.getKey() + " failed", x);
                return "its version constraint on the service " + dependency.getKey() + " failed";
            }
        }
        return null;
    }

    /** The service with this id among the given ones, or null. */
    private static Service byId(String id, List<Service> services) {
        for (Service service : services) {
            if (id != null && id.equals(id(service))) {
                return service;
            }
        }
        return null;
    }

    /** The id of a service, or null where it cannot say. */
    private static String id(Service service) {
        try {
            return service.id();
        }
        catch (RuntimeException | LinkageError x) {
            return null;
        }
    }

    /** Whether a service is one of these, by identity: a service is not required to define equality. */
    private static boolean contains(List<Service> services, Service service) {
        for (Service candidate : services) {
            if (candidate == service) {
                return true;
            }
        }
        return false;
    }

    /** A service the server ships with can answer about more than one kind of node. */
    private static void sort(Service service, List<ComponentDataProvider> components,
                             List<LicenseDataProvider> licenses,
                             List<VulnerabilityDataProvider> vulnerabilities,
                             List<Analysis> analyses) {
        if (service instanceof ComponentDataProvider) {
            components.add((ComponentDataProvider) service);
        }
        if (service instanceof LicenseDataProvider) {
            licenses.add((LicenseDataProvider) service);
        }
        if (service instanceof VulnerabilityDataProvider) {
            vulnerabilities.add((VulnerabilityDataProvider) service);
        }
        if (service instanceof Analysis) {
            analyses.add((Analysis) service);
        }
    }

    /**
     * The implementations of an interface the service loader finds, skipping the ones it cannot deliver.
     *
     * <p>The iterator is what fails: it throws a {@link ServiceConfigurationError} when a service file
     * names a class that is not there, or names one that cannot be instantiated. That is what a stale or
     * half built jar in the extensions directory looks like, so it is caught for each service in turn --
     * and the iteration continues, because the next entry may be fine.</p>
     */
    private static <T extends Service> List<T> discover(Class<T> type) {
        List<T> found = new ArrayList<>();
        Iterator<T> services = ServiceLoader.load(type).iterator();
        // the iterator consumes the entry it failed on, so failing is not the same as not advancing --
        // but this loop is the one place a bad jar could hang the server, so it is bounded rather than
        // trusting that
        int failures = 0;
        while (failures <= MAX_FAILURES) {
            try {
                if (!services.hasNext()) {
                    return found;
                }
                found.add(services.next());
            }
            catch (ServiceConfigurationError x) {
                failures++;
                LOGGER.error("a " + type.getSimpleName() + " could not be loaded and is not available, "
                        + "the jar it is declared in may be incomplete or built against another version "
                        + "of sbomble", x);
                // and on to the next one: one broken declaration is not the end of the list
            }
            catch (RuntimeException | LinkageError x) {
                failures++;
                LOGGER.error("a " + type.getSimpleName() + " failed while being constructed and is not "
                        + "available", x);
            }
        }
        LOGGER.error("giving up on looking for implementations of {} after {} failures", type.getName(),
                Integer.valueOf(MAX_FAILURES));
        return found;
    }

    /** Prepares a service and asks whether it is available. False if it is not to be used. */
    private static boolean start(Service service, Function<String,Context> contexts) {
        String id;
        try {
            id = service.id();
        }
        catch (RuntimeException x) {
            LOGGER.error("a service of " + service.getClass().getName() + " could not even say what its "
                    + "id is and is not available", x);
            return false;
        }
        if (id == null) {
            LOGGER.error("a service of " + service.getClass().getName() + " has no id and is not available");
            return false;
        }
        try {
            if (service.getVersion() == null) {
                LOGGER.error("service {} ({}) has no version and will not be used", id,
                        service.getClass().getName());
                return false;
            }
            service.init(contexts.apply(id));
            service.available();
            LOGGER.info("service {} ({}) is available: {}", id, service.getClass().getName(),
                    service.name());
            return true;
        }
        catch (ServiceUnavailableException x) {
            LOGGER.warn("service {} ({}) is unavailable and will not be used: {}", id,
                    service.getClass().getName(), x.getMessage());
        }
        catch (RuntimeException | LinkageError x) {
            LOGGER.error("service " + id + " (" + service.getClass().getName() + ") failed while it was "
                    + "being prepared and will not be used", x);
        }
        return false;
    }

    /** The component data providers that are in use, in the order they are asked. */
    public List<ComponentDataProvider> componentDataProviders() {
        return componentDataProviders;
    }

    /** The license data providers that are in use. */
    public List<LicenseDataProvider> licenseDataProviders() {
        return licenseDataProviders;
    }

    /** The vulnerability data providers that are in use. */
    public List<VulnerabilityDataProvider> vulnerabilityDataProviders() {
        return vulnerabilityDataProviders;
    }

    @Override
    public Optional<ComponentDataProvider> componentData(String id) {
        for (ComponentDataProvider provider : componentDataProviders) {
            if (id != null && id.equals(id(provider))) {
                return Optional.of(provider);
            }
        }
        return Optional.empty();
    }

    @Override
    public Optional<VulnerabilityDataProvider> vulnerabilityData(String id) {
        for (VulnerabilityDataProvider provider : vulnerabilityDataProviders) {
            if (id != null && id.equals(id(provider))) {
                return Optional.of(provider);
            }
        }
        return Optional.empty();
    }

    /** The analyses that are in use: the ones that started and whose dependencies are satisfied. */
    public List<Analysis> analysisProviders() {
        return analysisProviders;
    }

    /**
     * The kind of node a data provider answers about: <code>component</code>, <code>license</code> or
     * <code>vulnerability</code>. A provider that answers about more than one is reported for each.
     */
    public List<String> kinds(DataProvider provider) {
        List<String> kinds = new ArrayList<>();
        if (componentDataProviders.contains(provider)) {
            kinds.add("component");
        }
        if (licenseDataProviders.contains(provider)) {
            kinds.add("license");
        }
        if (vulnerabilityDataProviders.contains(provider)) {
            kinds.add("vulnerability");
        }
        return kinds;
    }

    /** All data providers that are in use, each of them once. */
    public List<DataProvider> dataProviders() {
        List<DataProvider> all = new ArrayList<>();
        for (DataProvider provider : componentDataProviders) {
            all.add(provider);
        }
        for (DataProvider provider : licenseDataProviders) {
            if (!all.contains(provider)) {
                all.add(provider);
            }
        }
        for (DataProvider provider : vulnerabilityDataProviders) {
            if (!all.contains(provider)) {
                all.add(provider);
            }
        }
        return Collections.unmodifiableList(all);
    }

    /**
     * Releases what the services hold, when the server shuts down. A service that throws is logged and
     * the rest are still closed.
     */
    public void close() {
        List<Service> services = new ArrayList<>(dataProviders());
        for (Analysis analysis : analysisProviders) {
            if (!contains(services, analysis)) {
                services.add(analysis);
            }
        }
        for (Service service : services) {
            release(service);
        }
    }

    /** Releases what one service holds. A service that fails to close does not stop the others. */
    private static void release(Service service) {
        try {
            service.close();
        }
        catch (RuntimeException | LinkageError x) {
            LOGGER.error("service " + service.getClass().getName() + " failed while it was being closed",
                    x);
        }
    }
}
