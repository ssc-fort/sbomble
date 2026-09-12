/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.api;

import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.DataProvider;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Services;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the way the properties of a node are collected from the data providers: what a provider
 * contributes, what happens when one of them does not answer, and that one slow provider does not decide
 * how long a response takes.
 *
 * <p>The test is in the package of the class it tests: it drives the collecting directly, with providers
 * of its own, rather than through the providers the service loader happens to find. The way the loaded
 * providers reach a response is covered by <code>io.sbomble.APITest</code>.</p>
 *
 * @author jens dietrich
 */
public class NodePropertiesTest {

    /** A provider that answers with the properties it was built with. */
    static class Answers implements ComponentDataProvider {
        private final String id;
        private final Map<String,Object> data;
        Answers(String id, Map<String,Object> data) {
            this.id = id;
            this.data = data;
        }
        @Override public void available() {}
        @Override public String about() { return "answers"; }
        @Override public String name() { return id.toUpperCase(); }
        @Override public String id() { return id; }
        @Override public Map<String,Object> data(String node) { return data; }
    }

    /** A provider that throws what it was built with. */
    static class Throws implements ComponentDataProvider {
        private final String id;
        private final Exception thrown;
        Throws(String id, Exception thrown) {
            this.id = id;
            this.thrown = thrown;
        }
        @Override public void available() {}
        @Override public String about() { return "throws"; }
        @Override public String name() { return id.toUpperCase(); }
        @Override public String id() { return id; }
        @Override public Map<String,Object> data(String node) throws ServiceUnavailableException {
            if (thrown instanceof ServiceUnavailableException) {
                throw (ServiceUnavailableException) thrown;
            }
            throw (RuntimeException) thrown;
        }
    }

    /** A provider that takes longer than it is given. */
    static class Slow implements ComponentDataProvider {
        private final String id;
        private final long millis;
        Slow(String id, long millis) {
            this.id = id;
            this.millis = millis;
        }
        @Override public void available() {}
        @Override public String about() { return "slow"; }
        @Override public String name() { return id.toUpperCase(); }
        @Override public String id() { return id; }
        @Override public Map<String,Object> data(String node) {
            try {
                Thread.sleep(millis);
            }
            catch (InterruptedException x) {
                Thread.currentThread().interrupt();
            }
            return Map.of("late", Boolean.TRUE);
        }
    }

    /**
     * A registry with nothing in it. These tests drive the collecting with providers of their own rather
     * than with the ones a server would have loaded, so the registry is only there to be handed over.
     */
    private static Services none() {
        return Services.load(id -> null, List.of());
    }

    private static Map<String,Object> properties(String... keysAndValues) {
        Map<String,Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i = i + 2) {
            map.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    /** Every provider that answers gets a block, and the blocks are in the order of the providers. */
    @Test
    public void testBlocksAreKeyedByProviderInOrder() {
        List<DataProvider> providers = List.of(
                new Answers("one", properties("a", "1")),
                new Answers("two", properties("b", "2")));
        Map<String,Object> collected = new NodeProperties(none(), 3000).collect(providers, "any");
        assertEquals(List.of("one", "two"), new ArrayList<>(collected.keySet()));
        assertEquals(properties("a", "1"), collected.get("one"));
        assertEquals(properties("b", "2"), collected.get("two"));
    }

    /**
     * A provider that does not know the node contributes nothing: an id can be a purl a backend has never
     * seen, and a provider saying so is not a failure.
     */
    @Test
    public void testProviderThatDoesNotKnowTheNodeIsLeftOut() {
        List<DataProvider> providers = List.of(
                new Throws("unknown", new IllegalArgumentException("no such component")),
                new Answers("known", properties("a", "1")));
        Map<String,Object> collected = new NodeProperties(none(), 3000).collect(providers, "any");
        assertFalse(collected.containsKey("unknown"));
        assertTrue(collected.containsKey("known"));
    }

    /** A provider with nothing to say is left out rather than shown as an empty block. */
    @Test
    public void testProviderWithNoPropertiesIsLeftOut() {
        List<DataProvider> providers = List.of(new Answers("empty", properties()));
        assertTrue(new NodeProperties(none(), 3000).collect(providers, "any").isEmpty());
    }

    /**
     * A provider that was available when the server started and then fails still gets a block, carrying
     * what went wrong. That a provider was asked and could not answer is worth showing.
     */
    @Test
    public void testProviderThatFailsContributesAnError() {
        List<DataProvider> providers = List.of(
                new Throws("down", new ServiceUnavailableException("the backend answered 503")),
                new Answers("up", properties("a", "1")));
        Map<String,Object> collected = new NodeProperties(none(), 3000).collect(providers, "any");
        assertEquals(Map.of(NodeProperties.ERROR, "the backend answered 503"), collected.get("down"));
        // the provider that answered is not affected by the one that did not
        assertEquals(properties("a", "1"), collected.get("up"));
    }

    /** A provider that throws something unexpected is reported the same way, not propagated. */
    @Test
    public void testProviderThatThrowsUnexpectedlyContributesAnError() {
        List<DataProvider> providers = List.of(
                new Throws("broken", new IllegalStateException("no connection pool")));
        Map<String,Object> collected = new NodeProperties(none(), 3000).collect(providers, "any");
        assertEquals(Map.of(NodeProperties.ERROR, "no connection pool"), collected.get("broken"));
    }

    /** A provider that overruns is reported as having timed out, and its answer is discarded. */
    @Test
    public void testProviderThatOverrunsTimesOut() {
        List<DataProvider> providers = List.of(new Slow("slow", 10000), new Answers("fast",
                properties("a", "1")));
        Map<String,Object> collected = new NodeProperties(none(), 200).collect(providers, "any");
        assertTrue(String.valueOf(((Map<?,?>) collected.get("slow")).get(NodeProperties.ERROR))
                .contains("200ms"));
        assertEquals(properties("a", "1"), collected.get("fast"));
    }

    /**
     * The providers are asked at the same time, so the timeout bounds the response however many of them
     * are slow: three providers that never answer cost one timeout, not three.
     */
    @Test
    public void testSlowProvidersDoNotAddUp() {
        List<DataProvider> providers = List.of(new Slow("a", 10000), new Slow("b", 10000),
                new Slow("c", 10000));
        long started = System.currentTimeMillis();
        Map<String,Object> collected = new NodeProperties(none(), 400).collect(providers, "any");
        long took = System.currentTimeMillis() - started;
        assertEquals(3, collected.size());
        assertTrue(took < 2000, "three providers that time out took " + took + "ms, the timeout is 400ms");
    }

    /** A provider is asked once per node, not once per property. */
    @Test
    public void testProviderIsAskedOnce() {
        AtomicInteger calls = new AtomicInteger();
        ComponentDataProvider counting = new ComponentDataProvider() {
            @Override public void available() {}
            @Override public String about() { return "counts"; }
            @Override public String name() { return "Counting"; }
            @Override public String id() { return "counting"; }
            @Override public Map<String,Object> data(String node) {
                calls.incrementAndGet();
                return Map.of("a", "1");
            }
        };
        new NodeProperties(none(), 3000).collect(List.of(counting), "any");
        assertEquals(1, calls.get());
    }
}
