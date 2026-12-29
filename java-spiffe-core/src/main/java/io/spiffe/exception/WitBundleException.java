package io.spiffe.exception;

/**
 * Checked exception thrown when there is an error creating a WIT Bundle.
 */
public class WitBundleException extends Exception {
    public WitBundleException(final String message) {
        super(message);
    }

    public WitBundleException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
