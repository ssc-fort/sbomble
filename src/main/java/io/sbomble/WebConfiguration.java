/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * Web configuration. The API is used by a browser based client that is served from a different origin
 * during development, therefore cross origin requests are allowed -- configure
 * <code>sbomble.cors-allowed-origins</code> to restrict this.
 *
 * @author jens dietrich
 */
@Configuration
public class WebConfiguration implements WebMvcConfigurer {

    private final SbombleProperties properties;

    public WebConfiguration(SbombleProperties properties) {
        this.properties = properties;
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        List<String> origins = properties.getCorsAllowedOrigins();
        if (origins.isEmpty()) {
            return;
        }
        registry.addMapping("/**")
                .allowedOrigins(origins.toArray(new String[0]))
                .allowedMethods("GET", "POST", "DELETE", "OPTIONS");
    }
}
