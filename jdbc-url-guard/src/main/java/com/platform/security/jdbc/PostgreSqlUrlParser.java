package com.platform.security.jdbc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * pgjdbc URL grammar:
 *
 *   jdbc:postgresql://host1[:port1][,host2[:port2]...][/database][?k=v...]
 *   jdbc:postgresql:database[?k=v...]        (no-authority form)
 *
 * pgjdbc URL-decodes query parameter names and values, so a filter that
 * only matches the raw spelling is bypassed by e.g. %73ocketFactory=...
 * The canonicalization in {@link UrlProperty} covers this; this parser
 * only has to split the URL the same way the driver does.
 */
final class PostgreSqlUrlParser implements JdbcUrlParser {

    private static final String PREFIX = "jdbc:postgresql:";
    private static final String AUTHORITY_PREFIX = "jdbc:postgresql://";

    @Override
    public ParsedJdbcUrl parse(String url) {
        String lower = url.toLowerCase(java.util.Locale.ROOT);
        if (!lower.startsWith(PREFIX)) {
            throw new JdbcUrlSecurityException("Not a PostgreSQL JDBC URL");
        }

        if (lower.startsWith(AUTHORITY_PREFIX)) {
            return parseAuthorityForm(url);
        }
        return parseBareForm(url);
    }

    private ParsedJdbcUrl parseAuthorityForm(String url) {
        String rest = url.substring(AUTHORITY_PREFIX.length());
        int q = rest.indexOf('?');
        String head = q < 0 ? rest : rest.substring(0, q);
        String query = q < 0 ? "" : rest.substring(q + 1);

        String authority;
        String database = null;
        int slash = head.indexOf('/');
        if (slash < 0) {
            authority = head;
        } else {
            authority = head.substring(0, slash);
            database = head.substring(slash + 1);
            if (database.indexOf('/') >= 0) {
                throw new JdbcUrlSecurityException(
                        "Malformed PostgreSQL URL: '/' inside database name");
            }
        }

        List<String> hosts = new ArrayList<>();
        if (!authority.isEmpty()) {
            for (String entry : authority.split(",", -1)) {
                ParserSupport.validateHostEntry(entry);
                hosts.add(entry);
            }
        }
        // Empty authority (jdbc:postgresql:///db) is legal in pgjdbc and
        // means localhost — structurally fine, no properties can hide in it.

        return new ParsedJdbcUrl(DriverType.POSTGRESQL, AUTHORITY_PREFIX, hosts,
                database, ParserSupport.parseQuery(query), url);
    }

    private ParsedJdbcUrl parseBareForm(String url) {
        // jdbc:postgresql:database[?k=v...]
        String rest = url.substring(PREFIX.length());
        int q = rest.indexOf('?');
        String database = q < 0 ? rest : rest.substring(0, q);
        String query = q < 0 ? "" : rest.substring(q + 1);
        if (database.isEmpty()) {
            throw new JdbcUrlSecurityException(
                    "Malformed PostgreSQL URL: missing database name");
        }
        if (database.indexOf('/') >= 0) {
            throw new JdbcUrlSecurityException(
                    "Malformed PostgreSQL URL: '/' in database name of no-authority form");
        }
        return new ParsedJdbcUrl(DriverType.POSTGRESQL, PREFIX,
                Collections.emptyList(), database,
                ParserSupport.parseQuery(query), url);
    }
}
