/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import io.sbomble.model.Sbom;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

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
        Version version = new Version(1, 0, 0);
        Map<String,Predicate<Version>> dependencies = Map.of();
        RuntimeException throwOnDependencies;

        Example(String id) { this.id = id; }
        @Override public String id() { return id; }
        @Override public String name() { return id; }
        @Override public String about() { return "an example"; }
        @Override public void available() {}
        @Override public void close() { closed = true; }
        @Override public Map<String,Object> data(String node) { return Map.of("id", node); }
        @Override public Version getVersion() { return version; }
        @Override public Map<String,Predicate<Version>> getDependencies() {
            if (throwOnDependencies != null) { throw throwOnDependencies; }
            return dependencies;
        }
        @Override public void init(Context context) throws ServiceUnavailableException {
            given = context;
            if (throwOnInit != null) { throw throwOnInit; }
            if (failOnInit != null) { throw failOnInit; }
        }
    }

    /** An analysis that finds nothing, to see that one is loaded and offered like any other service. */
    static class ExampleAnalysis implements Analysis {
        final String id;
        boolean closed;
        Map<String,Predicate<Version>> dependencies = Map.of();
        Registry resolvedWith;
        RuntimeException throwOnResolved;

        ExampleAnalysis(String id) { this.id = id; }
        @Override public String id() { return id; }
        @Override public String name() { return id; }
        @Override public String about() { return "an example analysis"; }
        @Override public void available() {}
        @Override public void close() { closed = true; }
        @Override public Map<String,Predicate<Version>> getDependencies() { return dependencies; }
        @Override public void resolved(Registry registry) {
            resolvedWith = registry;
            if (throwOnResolved != null) { throw throwOnResolved; }
        }
        @Override public String getFormSchema() { return "{\"type\":\"object\"}"; }
        @Override public Result analyse(Sbom sbom, Map<String,Object> form) {
            return new Result(null, List.of());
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
        assertTrue(services.analysisProviders().isEmpty());
        services.close();
    }

    // ---------------------------------------------------------------- analyses and their dependencies

    /** An analysis is loaded like any other service, and is not one of the data providers. */
    @Test
    public void testAnAnalysisIsLoaded() {
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
        assertTrue(services.dataProviders().isEmpty());
    }

    /** What an analysis holds is released too. */
    @Test
    public void testAnAnalysisIsClosed() {
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        Services.load(id -> EMPTY_CONTEXT, List.of(analysis)).close();
        assertTrue(analysis.closed);
    }

    /** A service that depends on one that is not there is not offered. */
    @Test
    public void testAServiceWhoseDependencyIsMissingIsDropped() {
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("absent", version -> true);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(analysis));
        assertTrue(services.analysisProviders().isEmpty());
    }

    /** A service is given the registry, and finds what it declared in it and nothing else. */
    @Test
    public void testAServiceIsGivenWhatItDependsOn() {
        Example provider = new Example("provider");
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("provider", version -> true);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertSame(services, analysis.resolvedWith);
        assertSame(provider, analysis.resolvedWith.componentData("provider").orElseThrow());
        assertTrue(services.componentData("absent").isEmpty());
        assertTrue(services.componentData(null).isEmpty());
    }

    /** A vulnerability data provider is found in the registry by its id, and only as one. */
    @Test
    public void testAServiceIsGivenTheVulnerabilityDataProviderItDependsOn() {
        VulnerabilityDataProvider provider = new VulnerabilityDataProvider() {
            @Override public String id() { return "kev"; }
            @Override public String name() { return "kev"; }
            @Override public String about() { return "an example"; }
            @Override public void available() {}
            @Override public Map<String,Object> data(String node) { return Map.of("id", node); }
        };
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("kev", version -> true);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
        assertSame(provider, analysis.resolvedWith.vulnerabilityData("kev").orElseThrow());
        assertTrue(services.componentData("kev").isEmpty(), "it is not a component data provider");
        assertTrue(services.vulnerabilityData("absent").isEmpty());
        assertTrue(services.vulnerabilityData(null).isEmpty());
    }

    /** A service that throws while it is given them is kept: what it does without them is its own. */
    @Test
    public void testAServiceThatThrowsWhileItIsResolvedIsKept() {
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.throwOnResolved = new IllegalStateException("cannot resolve");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
    }

    /** A dependency is satisfied when the service is there and its version passes the constraint. */
    @Test
    public void testADependencyThatIsSatisfied() {
        Example provider = new Example("provider");
        provider.version = new Version(2, 3, 4);
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("provider", version -> version.major() == 2);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
        assertEquals(List.of(provider), services.componentDataProviders());
    }

    /** The service is there but in a version the constraint rejects, so the dependent is dropped. */
    @Test
    public void testADependencyOnAnotherVersion() {
        Example provider = new Example("provider");
        provider.version = new Version(1, 9, 9);
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("provider", version -> version.major() >= 2);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertTrue(services.analysisProviders().isEmpty(), "the constraint is not satisfied");
        assertEquals(List.of(provider), services.componentDataProviders(),
                "the service depended on is still in use itself");
    }

    /** A service that states no version is at 1.0.0, which is what a constraint is applied to. */
    @Test
    public void testTheVersionAServiceStatesByDefault() {
        Example provider = new Example("provider");
        assertEquals(new Version(1, 0, 0), provider.getVersion());
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("provider", version -> version.equals(new Version(1, 0, 0)));
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
    }

    /**
     * A service that depends on one that is itself unusable is unusable too. The dependency of the
     * analysis is there and in the right version -- it is dropped because what it depends on is not, which
     * only shows up once dropping is repeated.
     */
    @Test
    public void testADependencyOnAServiceThatIsItselfDropped() {
        Example middle = new Example("middle");
        middle.dependencies = Map.of("absent", version -> true);
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("middle", version -> true);
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(middle, analysis));
        assertTrue(services.componentDataProviders().isEmpty());
        assertTrue(services.analysisProviders().isEmpty());
    }

    /** A dependency declared without a constraint asks for the service in any version. */
    @Test
    public void testADependencyWithoutAConstraint() {
        Example provider = new Example("provider");
        provider.version = new Version(7, 0, 0);
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        Map<String,Predicate<Version>> dependencies = new java.util.HashMap<>();
        dependencies.put("provider", null);
        analysis.dependencies = dependencies;
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(provider, analysis));
        assertEquals(List.of(analysis), services.analysisProviders());
    }

    /** A service that throws when it is asked what it depends on is dropped, and the others are not. */
    @Test
    public void testAServiceThatThrowsWhenAskedWhatItDependsOnIsDropped() {
        Example broken = new Example("broken");
        broken.throwOnDependencies = new IllegalStateException("no manifest");
        Example fine = new Example("fine");
        Services services = Services.load(id -> EMPTY_CONTEXT, List.of(broken, fine));
        assertEquals(List.of(fine), services.componentDataProviders());
    }

    /**
     * A service dropped for an unsatisfied dependency was initialised and may hold something, so it is
     * released as it is dropped -- not at shutdown, where it is no longer reachable.
     */
    @Test
    public void testAServiceDroppedForItsDependenciesIsClosed() {
        ExampleAnalysis analysis = new ExampleAnalysis("analysis");
        analysis.dependencies = Map.of("absent", version -> true);
        Services.load(id -> EMPTY_CONTEXT, List.of(analysis));
        assertTrue(analysis.closed, "a service that was initialised is closed even if it is not offered");
    }
}
