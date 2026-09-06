/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.example;

import io.sbomble.spi.Context;
import io.sbomble.spi.DataProvider;
import io.sbomble.spi.Document;
import io.sbomble.spi.ServiceUnavailableException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * What the three providers of this plugin have in common. It answers with made up data, and exists to
 * show what a plugin is made of rather than to say anything true about a component.
 *
 * <p>Note the package: a plugin does <em>not</em> put its classes in <code>io.sbomble.spi</code> or
 * anywhere else inside the namespace of the server. Everything in the extensions directory shares one
 * class loader with sbomble, so a plugin that used the server's packages would be sharing them, with all
 * that follows for sealing, split packages and which class wins.</p>
 *
 * @author jens dietrich
 */
abstract class ExampleDataProvider implements DataProvider {

    /**
     * What the server offered this service, kept from {@link #init(Context)}. This is the only thing a
     * service is given -- it is constructed by the java service loader, so there is no constructor to
     * pass anything to.
     */
    private Context context;

    /**
     * Prepared once, before the service is used. A real plugin reads its endpoint and its credentials
     * here and opens whatever client it needs; this one only remembers the context and refuses to run if
     * it was switched off.
     */
    @Override
    public void init(Context context) throws ServiceUnavailableException {
        this.context = context;
        // sbomble.service.<id>.enabled=false in application.properties, as -D, or as
        // SBOMBLE_SERVICE_<ID>_ENABLED in the environment
        if ("false".equalsIgnoreCase(context.setting("enabled").orElse("true"))) {
            throw new ServiceUnavailableException("switched off by its configuration");
        }
    }

    /** Nothing is held open, so there is nothing to release. Shown because a real plugin would. */
    @Override
    public void close() {}

    /** Always, once it has been initialised. A plugin that reaches a backend would check it here. */
    @Override
    public void available() throws ServiceUnavailableException {}

    @Override
    public Map<String,Object> data(String id) throws ServiceUnavailableException {
        if (context == null) {
            // init is called before anything else, so this only happens to a service someone constructed
            // and used directly, e.g. in a test
            throw new ServiceUnavailableException("this service has not been initialised");
        }
        Map<String,Object> data = new LinkedHashMap<>();
        data.put("foo", "bar");
        // the id the server asked about -- a purl, a CVE or a license name, which is what a real plugin
        // would send to its backend
        data.put("askedAbout", id);
        // a plugin can also read the SBOM document itself, without the domain model of the server and
        // without parsing it unless it wants to. Empty while no document is loaded.
        Optional<Document> document = context.document();
        if (document.isPresent()) {
            data.put("documentName", document.get().name());
            data.put("documentSize", Integer.valueOf(document.get().size()));
        }
        // and whatever it was configured with, here so that a reader can see a setting arrive
        context.setting("greeting").ifPresent(greeting -> data.put("greeting", greeting));
        return data;
    }
}
