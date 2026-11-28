package com.platform.security.jdbc;

import java.util.ArrayList;
import java.util.List;

/**
 * Shared helpers for the query-string style grammars (MySQL, PostgreSQL).
 */
final class ParserSupport {

    private ParserSupport() {
    }

    /**
     * Splits "k1=v1&k2=v2&k3" into properties, preserving order and raw
     * spelling. Strict: empty pairs ("a=1&&b=2", trailing '&') and empty
     * keys ("=v") are rejected, because drivers differ on whether they
     * tolerate them and a tolerant driver plus a strict filter is a
     * parser differential.
     */
    static List<UrlProperty> parseQuery(String query) {
        List<UrlProperty> props = new ArrayList<>();
        if (query.isEmpty()) {
            return props;
        }
        for (String pair : query.split("&", -1)) {
            if (pair.isEmpty()) {
                throw new JdbcUrlSecurityException(
                        "Malformed property list: empty '&'-separated segment");
            }
            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            if (key.isEmpty()) {
                throw new JdbcUrlSecurityException(
                        "Malformed property list: empty property name");
            }
            props.add(new UrlProperty(key, value));
        }
        return props;
    }

    /**
     * Validates one host[:port] or [ipv6]:port entry. Rejects anything
     * that could re-interpret the authority section: the MySQL
     * "address=(host=..)(port=..)(key=value)" syntax (which can smuggle
     * whole connection properties into the host list), userinfo
     * (user:pass@host), whitespace, and percent signs (drivers disagree
     * on decoding them in the authority).
     */
    static void validateHostEntry(String entry) {
        if (entry.isEmpty()) {
            throw new JdbcUrlSecurityException("Empty host in host list");
        }
        for (int i = 0; i < entry.length(); i++) {
            char c = entry.charAt(i);
            if (c == '(' || c == ')' || c == '=' || c == '@' || c == '/'
                    || c == '%' || Character.isWhitespace(c)) {
                throw new JdbcUrlSecurityException(
                        "Illegal character '" + c + "' in host entry '" + entry + "'");
            }
        }
        if (entry.charAt(0) == '[') {
            // [ipv6-literal] or [ipv6-literal]:port
            int close = entry.indexOf(']');
            if (close < 0) {
                throw new JdbcUrlSecurityException("Unterminated IPv6 literal in host entry");
            }
            String rest = entry.substring(close + 1);
            if (rest.isEmpty()) {
                return;
            }
            if (rest.charAt(0) != ':') {
                throw new JdbcUrlSecurityException(
                        "Unexpected characters after IPv6 literal in host entry");
            }
            validatePort(rest.substring(1));
            return;
        }
        int colon = entry.lastIndexOf(':');
        if (colon >= 0) {
            if (entry.indexOf(':') != colon) {
                throw new JdbcUrlSecurityException(
                        "IPv6 literals must be bracketed in host entry '" + entry + "'");
            }
            String host = entry.substring(0, colon);
            if (host.isEmpty()) {
                throw new JdbcUrlSecurityException("Empty host name in host entry");
            }
            validatePort(entry.substring(colon + 1));
        }
    }

    private static void validatePort(String port) {
        if (port.isEmpty()) {
            throw new JdbcUrlSecurityException("Empty port in host entry");
        }
        for (int i = 0; i < port.length(); i++) {
            if (!Character.isDigit(port.charAt(i))) {
                throw new JdbcUrlSecurityException("Non-numeric port '" + port + "'");
            }
        }
        int p;
        try {
            p = Integer.parseInt(port);
        } catch (NumberFormatException e) {
            throw new JdbcUrlSecurityException("Port out of range: '" + port + "'");
        }
        if (p < 1 || p > 65535) {
            throw new JdbcUrlSecurityException("Port out of range: " + p);
        }
    }
}
