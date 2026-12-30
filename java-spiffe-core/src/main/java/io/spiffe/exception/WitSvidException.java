package io.spiffe.exception;

/**
 * Checked exception thrown when a WIT-SVID cannot be parsed or is not valid.
 */
public class WitSvidException extends Exception {
    public WitSvidException(final String message) {
        super(message);
    }

    public WitSvidException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
