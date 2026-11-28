package com.platform.security.jdbc;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * Applies the per-driver property rules to a parsed URL and to a
 * companion java.util.Properties object (platforms commonly merge
 * user-supplied URL parameters with a Properties map before calling
 * DriverManager.getConnection(url, props) — both channels reach the
 * driver, so both are checked with the same rules).
 */
final class PropertyChecker {

    private PropertyChecker() {
    }

    static void checkUrlProperties(List<UrlProperty> props, DriverType type,
                                   ValidationPolicy policy) {
        Set<String> denied = union(PropertyRules.deniedFor(type), policy.extraDeniedKeys());
        Set<String> allowed = union(PropertyRules.allowedFor(type), policy.extraAllowedKeys());
        Set<String> seen = new HashSet<>();

        for (UrlProperty p : props) {
            // Deny-list: hit on ANY spelling variant (raw / decoded /
            // trimmed, all case-folded) blocks the URL.
            if (p.matchesAny(denied)) {
                throw new JdbcUrlSecurityException(
                        "Connection property '" + p.rawKey() + "' is not allowed "
                                + "for " + type + " data sources");
            }
            // Duplicate keys: drivers disagree on first-wins vs last-wins,
            // so duplicates are a parse-confusion vector. Reject unless the
            // policy explicitly tolerates them.
            String canonical = p.canonicalKey();
            if (!seen.add(canonical) && !policy.allowDuplicateProperties()) {
                throw new JdbcUrlSecurityException(
                        "Duplicate connection property '" + p.rawKey() + "'");
            }
            if (policy.mode() == ValidationPolicy.Mode.STRICT_ALLOWLIST
                    && !allowed.contains(canonical)) {
                throw new JdbcUrlSecurityException(
                        "Connection property '" + p.rawKey() + "' is not on the "
                                + "allow-list for " + type + " data sources");
            }
        }
    }

    static void checkPropertiesObject(Properties props, DriverType type,
                                      ValidationPolicy policy) {
        Set<String> denied = union(PropertyRules.deniedFor(type), policy.extraDeniedKeys());
        Set<String> allowed = union(PropertyRules.allowedFor(type), policy.extraAllowedKeys());

        for (Map.Entry<Object, Object> e : props.entrySet()) {
            if (!(e.getKey() instanceof String) || !(e.getValue() instanceof String)) {
                throw new JdbcUrlSecurityException(
                        "Connection Properties object contains a non-string entry; "
                                + "only string keys and values are accepted");
            }
            String key = (String) e.getKey();
            String value = (String) e.getValue();
            rejectControlChars(key, "property name");
            rejectControlChars(value, "value of property '" + key + "'");

            UrlProperty asUrlProp = new UrlProperty(key, value);
            if (asUrlProp.matchesAny(denied)) {
                throw new JdbcUrlSecurityException(
                        "Connection property '" + key + "' is not allowed for "
                                + type + " data sources");
            }
            if (policy.mode() == ValidationPolicy.Mode.STRICT_ALLOWLIST
                    && !allowed.contains(asUrlProp.canonicalKey())) {
                throw new JdbcUrlSecurityException(
                        "Connection property '" + key + "' is not on the "
                                + "allow-list for " + type + " data sources");
            }
        }
    }

    static void rejectControlChars(String s, String what) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                throw new JdbcUrlSecurityException(
                        "Control character in " + what);
            }
        }
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        if (b.isEmpty()) {
            return a;
        }
        Set<String> out = new HashSet<>(a);
        out.addAll(b);
        return out;
    }
}
