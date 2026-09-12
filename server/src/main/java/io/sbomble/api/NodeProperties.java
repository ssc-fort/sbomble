/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import io.sbomble.spi.DataProvider;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Services;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Collects the properties of a node from the data providers.
 *
 * <p>The properties of a component, a license or a vulnerability are not read off the document any more:
 * every provider that is loaded is asked about the node, and what it answers becomes a block of the
 * <code>properties</code> object of the response, keyed by the id of the provider. The properties the
 * document itself records are the answer of the provider <code>sbom</code>, which is one provider among
 * them, see <code>io.sbomble.spi.sbom</code>.</p>
 *
 * <p>A provider that does not know the node contributes nothing: an id can be a purl no backend has heard
 * of, and a provider saying so is not an error. A provider that fails contributes a block that carries an
 * <code>error</code> instead of properties, so that a client shows that the provider was asked and could
 * not answer rather than quietly leaving it out. A provider that was already unavailable when the server
 * started is not asked at all, it is not part of the server, see {@link Services}.</p>
 *
 * <p>Providers reach a network, so they are all asked at the same time and are then given
 * <code>sbomble.provider-timeout</code> milliseconds to answer. Because they run at the same time this
 * is what each of them gets and what all of them get together: a provider that overruns is reported as
 * having timed out and its answer is discarded, and the response is never held up for longer than the
 * timeout, however many providers are slow.</p>
 *
 * @author jens dietrich
 */
public class NodeProperties {

    public static final Logger LOGGER = LoggerFactory.getLogger(NodeProperties.class);

    /** The key an error is reported under in the block of a provider that could not answer. */
    public static final String ERROR = "error";

    private final Services services;
    private final long timeout;
    private final ExecutorService executor;

    /**
     * @param services the services in use, see {@link Services}
     * @param timeout how long a single provider is given to answer, in milliseconds. A value of zero or
     *                less means that a provider is given as long as it takes.
     */
    public NodeProperties(Services services, long timeout) {
        this.services = services;
        this.timeout = timeout;
        this.executor = Executors.newCachedThreadPool(new ThreadFactory() {
            private final AtomicInteger count = new AtomicInteger();
            @Override
            public Thread newThread(Runnable runnable) {
                Thread thread = new Thread(runnable, "sbomble-provider-" + count.incrementAndGet());
                // the pool must not keep the server alive, the work on it is always part of a request
                thread.setDaemon(true);
                return thread;
            }
        });
    }

    /** The properties of the component with this id, by provider. */
    public Map<String,Object> forComponent(String id) {
        return collect(services.componentDataProviders(), id);
    }

    /** The properties of the license with this id, by provider. */
    public Map<String,Object> forLicense(String id) {
        return collect(services.licenseDataProviders(), id);
    }

    /** The properties of the vulnerability with this id, by provider. */
    public Map<String,Object> forVulnerability(String id) {
        return collect(services.vulnerabilityDataProviders(), id);
    }

    /**
     * Asks every provider about the node and returns what they answered, keyed by the id of the provider
     * and in the order the providers are registered in.
     */
    Map<String,Object> collect(List<? extends DataProvider> providers, String id) {
        Map<String,Object> properties = new LinkedHashMap<>();
        if (providers.isEmpty()) {
            return properties;
        }
        // asked first, collected after, so that the providers run at the same time
        Map<DataProvider,Future<Map<String,Object>>> answers = new LinkedHashMap<>();
        for (DataProvider provider : providers) {
            answers.put(provider, executor.submit(() -> provider.data(id)));
        }
        // one deadline for all of them, taken once they are all running: waiting for each of them in
        // turn would give the last one the timeout of every provider before it
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
        for (Map.Entry<DataProvider,Future<Map<String,Object>>> answer : answers.entrySet()) {
            DataProvider provider = answer.getKey();
            Map<String,Object> block = block(provider, id, answer.getValue(), deadline);
            if (block != null) {
                // a provider that shares its id with another one, which the providers of a single kind
                // must not do, would otherwise silently replace it
                Object previous = properties.put(provider.id(), block);
                if (previous != null) {
                    LOGGER.error("two data providers report the id {}, the answer of {} is not returned",
                            provider.id(), provider.getClass().getName());
                    properties.put(provider.id(), previous);
                }
            }
        }
        return properties;
    }

    /**
     * The block a provider contributes: its properties, an error if it could not answer, or null if it
     * has nothing to say about this node.
     *
     * @param deadline when the providers are out of time, as {@link System#nanoTime()} reads it
     */
    private Map<String,Object> block(DataProvider provider, String id, Future<Map<String,Object>> answer,
                                     long deadline) {
        try {
            Map<String,Object> data = timeout > 0
                    ? answer.get(Math.max(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)
                    : answer.get();
            // a provider with nothing to say is left out rather than shown as an empty block
            return data == null || data.isEmpty() ? null : new LinkedHashMap<>(data);
        }
        catch (TimeoutException x) {
            answer.cancel(true);
            LOGGER.warn("the data provider {} did not answer about {} within {}ms", provider.id(), id,
                    Long.valueOf(timeout));
            return error("the provider did not answer within " + timeout + "ms");
        }
        catch (InterruptedException x) {
            answer.cancel(true);
            Thread.currentThread().interrupt();
            LOGGER.warn("interrupted while waiting for the data provider {}", provider.id());
            return error("interrupted while waiting for the provider");
        }
        catch (java.util.concurrent.ExecutionException x) {
            return failed(provider, id, x.getCause() == null ? x : x.getCause());
        }
    }

    /** The block for a provider that threw, null if what it threw means it does not know the node. */
    private Map<String,Object> failed(DataProvider provider, String id, Throwable x) {
        if (x instanceof IllegalArgumentException) {
            // the contract of DataProvider: this id is not one the provider has a node for. Not an
            // error, it is what a provider says about a component a backend has never seen
            LOGGER.debug("the data provider {} has no data for {}: {}", provider.id(), id,
                    x.getMessage());
            return null;
        }
        if (x instanceof ServiceUnavailableException) {
            LOGGER.warn("the data provider {} has become unavailable: {}", provider.id(), x.getMessage());
        } else {
            LOGGER.error("the data provider " + provider.id() + " failed for " + id, x);
        }
        return error(x.getMessage() == null ? x.getClass().getName() : x.getMessage());
    }

    private Map<String,Object> error(String message) {
        Map<String,Object> block = new LinkedHashMap<>();
        block.put(ERROR, message);
        return block;
    }
}
