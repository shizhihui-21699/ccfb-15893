package com.platform.security.jdbc;

import java.util.Locale;

/**
 * One key/value pair extracted from a JDBC URL, in the exact order and
 * spelling it appeared in. No decoding or case folding is applied to the
 * stored values; canonicalization happens at check time so that every
 * interpretation the real driver might apply can be examined.
 */
public final class UrlProperty {

    private final String rawKey;
    private final String rawValue;

    public UrlProperty(String rawKey, String rawValue) {
        this.rawKey = rawKey;
        this.rawValue = rawValue;
    }

    /** Key exactly as it appeared in the URL. */
    public String rawKey() {
        return rawKey;
    }

    /** Value exactly as it appeared in the URL (empty string if none). */
    public String rawValue() {
        return rawValue;
    }

    /**
     * All key spellings any of the supported drivers might resolve this
     * property to: the raw key lowercased, the percent-decoded key
     * lowercased, and the percent-decoded key trimmed and lowercased.
     * A deny-list hit on ANY variant blocks the URL, so an attacker gains
     * nothing from case tricks, %XX encoding or stray whitespace even if
     * only one driver version happens to normalize that variant.
     */
    boolean matchesAny(java.util.Set<String> canonicalKeys) {
        String decoded = UrlCodec.percentDecode(rawKey);
        return canonicalKeys.contains(rawKey.toLowerCase(Locale.ROOT))
                || canonicalKeys.contains(decoded.toLowerCase(Locale.ROOT))
                || canonicalKeys.contains(decoded.trim().toLowerCase(Locale.ROOT));
    }

    /** Canonical form used for duplicate detection and allow-listing. */
    String canonicalKey() {
        return UrlCodec.percentDecode(rawKey).trim().toLowerCase(Locale.ROOT);
    }
}
