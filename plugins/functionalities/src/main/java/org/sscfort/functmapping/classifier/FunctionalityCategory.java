package org.sscfort.functmapping.classifier;

import java.util.Arrays;

/** The 27 functional labels from package-functionality-taxonomy.md; review statuses are not labels. */
public enum FunctionalityCategory {
    NETWORK_CLIENT("network-client"),
    NETWORK_SERVER("network-server"),
    MESSAGING_IPC("messaging-ipc"),
    FILESYSTEM_READ("filesystem-read"),
    FILESYSTEM_WRITE("filesystem-write"),
    PERSISTENCE_CACHING("persistence-caching"),
    STRUCTURED_DATA("structured-data"),
    SERIALIZATION("serialization"),
    TEXT_PROCESSING("text-processing"),
    BINARY_ARCHIVES("binary-archives"),
    CRYPTOGRAPHY("cryptography"),
    IDENTITY_ACCESS("identity-access"),
    CONFIGURATION_SECRETS("configuration-secrets"),
    LOGGING_OBSERVABILITY("logging-observability"),
    PROCESS_OS("process-os"),
    CONCURRENCY_SCHEDULING("concurrency-scheduling"),
    REFLECTION_DYNAMIC_LOADING("reflection-dynamic-loading"),
    CODE_GENERATION_EXECUTION("code-generation-execution"),
    NATIVE_HARDWARE("native-hardware"),
    COLLECTIONS_ALGORITHMS("collections-algorithms"),
    TIME_LOCALIZATION("time-localization"),
    NUMERICAL_DATA_ML("numerical-data-ml"),
    UI_RENDERING_TEMPLATES("ui-rendering-templates"),
    MEDIA_DOCUMENTS("media-documents"),
    TESTING_VERIFICATION("testing-verification"),
    BUILD_DEVELOPMENT("build-development"),
    APPLICATION_COMPOSITION("application-composition");

    private final String label;

    FunctionalityCategory(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    public static FunctionalityCategory fromLabel(String label) {
        return Arrays.stream(values()).filter(value -> value.label.equals(label)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown functionality category: " + label));
    }

    @Override
    public String toString() {
        return label;
    }
}
