package com.platform.security.jdbc;

import java.util.EnumMap;
import java.util.Map;
import java.util.Properties;

/**
 * Entry point: validates a user-supplied JDBC connection URL (and the
 * optional companion Properties object) before the platform hands them
 * to DriverManager.
 *
 * Usage:
 * <pre>
 *   // simplest — default policy (deny-list mode)
 *   ParsedJdbcUrl parsed = JdbcUrlValidator.validate(url);
 *
 *   // when the platform also passes a Properties object to the driver
 *   JdbcUrlValidator.validate(url, props);
 *
 *   // highest assurance — only known-benign properties survive
 *   ValidationPolicy strict = ValidationPolicy.builder()
 *       .mode(ValidationPolicy.Mode.STRICT_ALLOWLIST)
 *       .build();
 *   JdbcUrlValidator.validate(url, props, strict);
 * </pre>
 *
 * Design notes (why the checks look the way they do) are in README.md.
 * The short version: every check is applied to every spelling the real
 * driver might resolve — raw, percent-decoded, trimmed, case-folded —
 * and anything the driver-specific parser cannot fully account for is
 * rejected rather than passed through.
 */
public final class JdbcUrlValidator {

    private static final Map<DriverType, JdbcUrlParser> PARSERS =
            new EnumMap<>(DriverType.class);

    static {
        PARSERS.put(DriverType.MYSQL, new MySqlUrlParser());
        PARSERS.put(DriverType.POSTGRESQL, new PostgreSqlUrlParser());
        PARSERS.put(DriverType.H2, new H2UrlParser());
    }

    private JdbcUrlValidator() {
    }

    /**
     * Validates a JDBC URL with the default policy.
     *
     * @return the parsed URL, for inspection/logging
     * @throws JdbcUrlSecurityException if the URL is malformed, uses an
     *         unsupported driver, or carries a dangerous property
     */
    public static ParsedJdbcUrl validate(String url) {
        return validate(url, null, ValidationPolicy.defaults());
    }

    /** Validates a JDBC URL plus the Properties object passed alongside it. */
    public static ParsedJdbcUrl validate(String url, Properties connectionProps) {
        return validate(url, connectionProps, ValidationPolicy.defaults());
    }

    /** Validates a JDBC URL (and optional Properties object) under a custom policy. */
    public static ParsedJdbcUrl validate(String url, Properties connectionProps,
                                         ValidationPolicy policy) {
        if (url == null) {
            throw new JdbcUrlSecurityException("JDBC URL is null");
        }
        if (url.isEmpty()) {
            throw new JdbcUrlSecurityException("JDBC URL is empty");
        }
        if (url.length() > policy.maxUrlLength()) {
            throw new JdbcUrlSecurityException(
                    "JDBC URL exceeds maximum length of " + policy.maxUrlLength());
        }
        PropertyChecker.rejectControlChars(url, "JDBC URL");

        DriverType type = DriverType.fromUrl(url);
        ParsedJdbcUrl parsed = PARSERS.get(type).parse(url);
        PropertyChecker.checkUrlProperties(parsed.properties(), type, policy);

        if (connectionProps != null) {
            PropertyChecker.checkPropertiesObject(connectionProps, type, policy);
        }
        return parsed;
    }
}
