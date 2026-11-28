package com.platform.security.jdbc;

import java.util.Locale;

/**
 * The JDBC drivers the platform allows end users to connect with.
 * Anything that does not match one of these prefixes is rejected outright:
 * the platform only supports MySQL, PostgreSQL and H2, and accepting an
 * arbitrary jdbc: sub-protocol would let a user load any driver on the
 * classpath (each with its own URL grammar we do not parse).
 */
public enum DriverType {
    MYSQL,
    POSTGRESQL,
    H2;

    /**
     * Determines the driver from the URL prefix. Matching is
     * case-insensitive on the "jdbc:" scheme itself (JDBC treats the
     * scheme case-insensitively) but exact on the sub-protocol, because
     * DriverManager accepts e.g. "JDBC:mysql:" but the drivers register
     * lowercase sub-protocols.
     */
    public static DriverType fromUrl(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("jdbc:")) {
            throw new JdbcUrlSecurityException(
                    "Not a JDBC URL (must start with 'jdbc:')");
        }
        if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mysql+")) {
            return MYSQL;
        }
        if (lower.startsWith("jdbc:postgresql:")) {
            return POSTGRESQL;
        }
        if (lower.startsWith("jdbc:h2:")) {
            return H2;
        }
        throw new JdbcUrlSecurityException(
                "Unsupported JDBC sub-protocol. Only MySQL, PostgreSQL and H2 are allowed.");
    }
}
