package com.platform.security.jdbc;

/**
 * Thrown when a JDBC connection URL (or its companion Properties object)
 * fails security validation. The message is safe to show to the user who
 * submitted the URL: it names the offending property or structure, never
 * internal state.
 */
public class JdbcUrlSecurityException extends RuntimeException {

    public JdbcUrlSecurityException(String message) {
        super(message);
    }

    public JdbcUrlSecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}
