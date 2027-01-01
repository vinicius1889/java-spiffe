package io.spiffe.exception;

/**
 * Checked exception thrown when there is an error creating or initializing a WIT source.
 */
public class WitSourceException extends Exception {
    public WitSourceException(final String message) {
        super(message);
    }

    public WitSourceException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
