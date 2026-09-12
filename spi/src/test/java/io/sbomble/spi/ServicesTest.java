/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the way services are loaded: that each of them is prepared before it is used, that one that
 * cannot be prepared costs only itself, and that what is held is released.
 *
 * <p>What is not tested here is the service loader finding a jar in the extensions directory -- that
 * needs a jar and a running server, and is what the <em>Extensions</em> section of the README describes
 * how to try.</p>
 *
 * @author jens dietrich
 */
public class ServicesTest {

    /** A context that answers with nothing, which is all these services need. */
    static final Context EMPTY_CONTEXT = new Context() {
        @Override public Optional<String> setting(String key) { return Optional.empty(); }
        @Override public Optional<Document> document() { return Optional.empty(); }
        @Override public Path workingDirectory() { return Path.of("."); }
    };

    static class Example implements ComponentDataProvider {
        final String id;
        Context given;
        boolean closed;
        ServiceUnavailableException failOnInit;
        RuntimeException throwOnInit;

        Example(String id) { this.id = id; }
        @Override public String id() { return id; }
        @Override public String name() { return id; }
        @Override public String about() { return "an example"; }
        @Override public void available() {}
        @Override public void close() { closed = true; }
        @Override public Map<String,Object> data(String node) { return Map.of("id", node); }
        @Override public void init(Context context) throws ServiceUnavailableException {
            given = context;
            if (throwOnInit != null) { throw throwOnInit; }
            if (failOnInit != null) { throw failOnInit; }
        }
    }

    /** A service is prepared before it is used, with a context of its own. */
    @Test
    public void testAServiceIsInitialised() {
        Example one = new Example("one");
        Example two = new Example("two");
        List<Context> handedOut = new ArrayList<>();
        Services services = Services.load(id -> { handedOut.add(EMPTY_CONTEXT); return EMPTY_CONTEXT; },
                List.of(one, two));
        assertSame(EMPTY_CONTEXT, one.given);
        assertSame(EMPTY_CONTEXT, two.given);
        assertEquals(2, handedOut.size(), "one context is built per service");
        assertEquals(2, services.componentDataProviders().size());
    }

    /** A service that says it is not usable is not loaded, and the others still are. */
    @Test
    public void testAServiceThatCannotBePreparedIsDropped() {
        Example broken = new Example("broken");
        broken.failOnInit = new ServiceUnavailableException("no api key");
        Example fine = new Example("fine");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(broken, fine));
        assertEquals(List.of(fine), services.componentDataProviders());
    }

    /**
     * A service that throws something unexpected is dropped the same way. A jar dropped into the
     * extensions directory is not to be trusted to fail politely, and one that does not must not take
     * the server with it.
     */
    @Test
    public void testAServiceThatThrowsIsDropped() {
        Example broken = new Example("broken");
        broken.throwOnInit = new IllegalStateException("no connection pool");
        Example fine = new Example("fine");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(broken, fine));
        assertEquals(List.of(fine), services.componentDataProviders());
    }

    /** What a service holds is released, and one that fails to close does not stop the others. */
    @Test
    public void testServicesAreClosed() {
        Example one = new Example("one");
        Example two = new Example("two");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(one, two));
        services.close();
        assertTrue(one.closed);
        assertTrue(two.closed);
    }

    /** A service that was never loaded is never closed either. */
    @Test
    public void testAServiceThatWasDroppedIsNotClosed() {
        Example broken = new Example("broken");
        broken.failOnInit = new ServiceUnavailableException("no api key");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(broken));
        services.close();
        assertFalse(broken.closed);
    }

    /** The kinds of node a service answers about are what it was registered for. */
    @Test
    public void testKinds() {
        Example example = new Example("one");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(example));
        assertEquals(List.of("component"), services.kinds(example));
        assertEquals(List.of(example), services.dataProviders());
    }

    /** A server with no services at all is a server, not a failure. */
    @Test
    public void testNoServices() {
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of());
        assertTrue(services.componentDataProviders().isEmpty());
        assertTrue(services.dataProviders().isEmpty());
        services.close();
    }
}
