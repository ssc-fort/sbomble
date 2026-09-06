/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The configuration of the server, see src/main/resources/application.properties.
 *
 * @author jens dietrich
 */
@Component
@ConfigurationProperties(prefix = "sbomble")
public class SbombleProperties {

    /** The SBOM loaded when the server starts. */
    private String sbom;

    /** The maximum number of nodes of a dependency tree returned by the tree API. */
    private int treeMaxNodes = 200000;

    /** The maximum number of entries returned by the listing APIs. */
    private int listMaxSize = 1000;

    /**
     * How long a single data provider is given to answer about a node, in milliseconds. A provider that
     * overruns is reported as having timed out, see io.sbomble.api.NodeProperties. Zero or less gives a
     * provider as long as it takes.
     */
    private long providerTimeout = 3000;

    /**
     * Where a service may write, e.g. to cache what it fetched. Each service gets a directory of its own
     * under this one, named after its id, and only if it asks for it -- see io.sbomble.spi.Context.
     */
    private String workingDirectory = System.getProperty("java.io.tmpdir", ".") + "/sbomble";

    /** The origins a browser based client may be served from, "*" allows any origin. */
    private List<String> corsAllowedOrigins = new ArrayList<>(Collections.singletonList("*"));

    public String getSbom() {
        return sbom;
    }

    public void setSbom(String sbom) {
        this.sbom = sbom;
    }

    public int getTreeMaxNodes() {
        return treeMaxNodes;
    }

    public void setTreeMaxNodes(int treeMaxNodes) {
        this.treeMaxNodes = treeMaxNodes;
    }

    public int getListMaxSize() {
        return listMaxSize;
    }

    public void setListMaxSize(int listMaxSize) {
        this.listMaxSize = listMaxSize;
    }

    public long getProviderTimeout() {
        return providerTimeout;
    }

    public void setProviderTimeout(long providerTimeout) {
        this.providerTimeout = providerTimeout;
    }

    public String getWorkingDirectory() {
        return workingDirectory;
    }

    public void setWorkingDirectory(String workingDirectory) {
        this.workingDirectory = workingDirectory;
    }

    public List<String> getCorsAllowedOrigins() {
        return corsAllowedOrigins;
    }

    public void setCorsAllowedOrigins(List<String> corsAllowedOrigins) {
        this.corsAllowedOrigins = corsAllowedOrigins == null
                ? new ArrayList<String>() : corsAllowedOrigins;
    }
}
