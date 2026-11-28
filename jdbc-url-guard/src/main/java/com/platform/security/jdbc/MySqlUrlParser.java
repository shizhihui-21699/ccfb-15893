package com.platform.security.jdbc;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Connector/J URL grammar:
 *
 *   jdbc:mysql://host1[:port1][,host2[:port2]...][/database][?k=v&k=v...]
 *   jdbc:mysql:loadbalance://...      (same shape)
 *   jdbc:mysql:replication://...      (same shape)
 *   jdbc:mysql+srv://host[/database][?k=v...]
 *
 * Anything starting with "jdbc:mysql" that matches none of these
 * prefixes is rejected (fail closed). The "address=(host=..)(key=value)"
 * host syntax — which can embed arbitrary connection properties inside
 * the authority, invisible to a query-string-only filter — is rejected
 * by the host-entry validation in {@link ParserSupport}.
 */
final class MySqlUrlParser implements JdbcUrlParser {

    private static final List<String> PREFIXES = Arrays.asList(
            "jdbc:mysql:loadbalance://",
            "jdbc:mysql:replication://",
            "jdbc:mysql+srv://",
            "jdbc:mysql://"
    );

    @Override
    public ParsedJdbcUrl parse(String url) {
        String prefix = null;
        String lower = url.toLowerCase(java.util.Locale.ROOT);
        for (String p : PREFIXES) {
            if (lower.startsWith(p)) {
                prefix = p;
                break;
            }
        }
        if (prefix == null) {
            throw new JdbcUrlSecurityException(
                    "Unrecognized MySQL URL scheme (allowed: jdbc:mysql://, "
                            + "jdbc:mysql:loadbalance://, jdbc:mysql:replication://, "
                            + "jdbc:mysql+srv://)");
        }

        String rest = url.substring(prefix.length());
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
                        "Malformed MySQL URL: '/' inside database name");
            }
        }

        if (authority.isEmpty()) {
            throw new JdbcUrlSecurityException(
                    "Malformed MySQL URL: missing host");
        }
        List<String> hosts = new ArrayList<>();
        for (String entry : authority.split(",", -1)) {
            ParserSupport.validateHostEntry(entry);
            hosts.add(entry);
        }

        return new ParsedJdbcUrl(DriverType.MYSQL, prefix, hosts, database,
                ParserSupport.parseQuery(query), url);
    }
}
