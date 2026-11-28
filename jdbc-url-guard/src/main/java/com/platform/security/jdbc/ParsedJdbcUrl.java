package com.platform.security.jdbc;

import java.util.Collections;
import java.util.List;

/**
 * The result of parsing a JDBC URL with the driver-specific grammar.
 * Exposed so callers can inspect (or log) what was validated; all
 * collections are unmodifiable.
 */
public final class ParsedJdbcUrl {

    private final DriverType driverType;
    private final String scheme;
    private final List<String> hosts;
    private final String database;
    private final List<UrlProperty> properties;
    private final String originalUrl;

    ParsedJdbcUrl(DriverType driverType, String scheme, List<String> hosts,
                  String database, List<UrlProperty> properties, String originalUrl) {
        this.driverType = driverType;
        this.scheme = scheme;
        this.hosts = Collections.unmodifiableList(hosts);
        this.database = database;
        this.properties = Collections.unmodifiableList(properties);
        this.originalUrl = originalUrl;
    }

    public DriverType driverType() {
        return driverType;
    }

    /** The URL prefix that was matched, e.g. "jdbc:mysql://". */
    public String scheme() {
        return scheme;
    }

    /** host or host:port entries; empty for embedded H2 URLs. */
    public List<String> hosts() {
        return hosts;
    }

    /** Database/schema name, or null if the URL carries none. */
    public String database() {
        return database;
    }

    /** Connection properties in URL order, raw spelling preserved. */
    public List<UrlProperty> properties() {
        return properties;
    }

    public String originalUrl() {
        return originalUrl;
    }
}
