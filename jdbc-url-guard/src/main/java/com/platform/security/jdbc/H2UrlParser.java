package com.platform.security.jdbc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * H2 URL grammar:
 *
 *   jdbc:h2:mem:name[;SETTING=value...]
 *   jdbc:h2:file:[path]name[;SETTING=value...]
 *   jdbc:h2:tcp://host[:port][/path]name[;SETTING=value...]
 *   jdbc:h2:ssl://host[:port]/name[;SETTING=value...]
 *   jdbc:h2:zip:~/db.zip!/name[;SETTING=value...]
 *   jdbc:h2:~/name[;SETTING=value...]
 *
 * H2 setting names are case-INSENSITIVE ("init" works as well as
 * "INIT"), so the deny check on keys must fold case. The first ';'
 * starts the settings section; H2 itself splits settings on ';', so
 * this parser does the same and rejects empty segments and keyless
 * entries rather than guessing how H2 would recover from them.
 */
final class H2UrlParser implements JdbcUrlParser {

    private static final String PREFIX = "jdbc:h2:";

    @Override
    public ParsedJdbcUrl parse(String url) {
        String lower = url.toLowerCase(java.util.Locale.ROOT);
        if (!lower.startsWith(PREFIX)) {
            throw new JdbcUrlSecurityException("Not an H2 JDBC URL");
        }
        String rest = url.substring(PREFIX.length());

        int semi = rest.indexOf(';');
        String location = semi < 0 ? rest : rest.substring(0, semi);
        String settings = semi < 0 ? "" : rest.substring(semi + 1);

        if (location.isEmpty()) {
            throw new JdbcUrlSecurityException("Malformed H2 URL: empty database location");
        }

        String scheme;
        if (lower.startsWith("tcp://", PREFIX.length())) {
            scheme = "jdbc:h2:tcp://";
            validateTcpAuthority(rest.substring("tcp://".length()));
        } else if (lower.startsWith("ssl://", PREFIX.length())) {
            scheme = "jdbc:h2:ssl://";
            validateTcpAuthority(rest.substring("ssl://".length()));
        } else if (lower.startsWith("mem:", PREFIX.length())) {
            scheme = "jdbc:h2:mem:";
        } else if (lower.startsWith("file:", PREFIX.length())) {
            scheme = "jdbc:h2:file:";
        } else if (lower.startsWith("zip:", PREFIX.length())) {
            scheme = "jdbc:h2:zip:";
        } else {
            // Relative path ("jdbc:h2:~/db", "jdbc:h2:./db", "jdbc:h2:db")
            scheme = PREFIX;
        }

        List<UrlProperty> props = new ArrayList<>();
        if (!settings.isEmpty()) {
            for (String segment : settings.split(";", -1)) {
                if (segment.isEmpty()) {
                    throw new JdbcUrlSecurityException(
                            "Malformed H2 settings: empty ';'-separated segment");
                }
                int eq = segment.indexOf('=');
                if (eq < 0) {
                    throw new JdbcUrlSecurityException(
                            "Malformed H2 setting (expected key=value): '" + segment + "'");
                }
                String key = segment.substring(0, eq).trim();
                if (key.isEmpty()) {
                    throw new JdbcUrlSecurityException(
                            "Malformed H2 setting: empty setting name");
                }
                props.add(new UrlProperty(key, segment.substring(eq + 1)));
            }
        }

        return new ParsedJdbcUrl(DriverType.H2, scheme,
                Collections.emptyList(), location, props, url);
    }

    private static void validateTcpAuthority(String afterScheme) {
        // host[:port][/path...] — the path may legitimately contain '/'
        // (e.g. tcp://host:9092/mem:test), so only the authority part is
        // checked as a host entry.
        int slash = afterScheme.indexOf('/');
        String authority = slash < 0 ? afterScheme : afterScheme.substring(0, slash);
        if (authority.isEmpty()) {
            throw new JdbcUrlSecurityException("Malformed H2 URL: missing host");
        }
        ParserSupport.validateHostEntry(authority);
    }
}
