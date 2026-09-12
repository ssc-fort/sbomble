package io.sbomble.spi;

/**
 * Signals that a service in unavailable, e.g. due to reasons such as:
 * - the user does not have access rights to the server
 * - a backend is not configured, e.g. the service requires API access but the API returns and error code, or there is no API key available
 * @author jens dietrich
 */

public class ServiceUnavailableException extends Exception {
    public ServiceUnavailableException() {
    }

    public ServiceUnavailableException(String message) {
        super(message);
    }

    public ServiceUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }

    public ServiceUnavailableException(Throwable cause) {
        super(cause);
    }

    public ServiceUnavailableException(String message, Throwable cause, boolean enableSuppression, boolean writableStackTrace) {
        super(message, cause, enableSuppression, writableStackTrace);
    }
}
