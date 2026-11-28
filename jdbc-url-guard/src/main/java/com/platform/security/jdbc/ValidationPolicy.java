package com.platform.security.jdbc;

import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Tuning knobs for {@link JdbcUrlValidator}. The defaults are the
 * recommended posture for a multi-tenant reporting platform:
 * deny-list mode (known-dangerous properties blocked, everything else
 * preserved), duplicate properties rejected, 4 KiB URL cap.
 */
public final class ValidationPolicy {

    public enum Mode {
        /** Block known-dangerous properties, pass everything else through. */
        DENYLIST,
        /** Only properties on the per-driver allow-list pass. Highest assurance. */
        STRICT_ALLOWLIST
    }

    private final Mode mode;
    private final boolean allowDuplicateProperties;
    private final int maxUrlLength;
    private final Set<String> extraDeniedKeys;
    private final Set<String> extraAllowedKeys;

    private ValidationPolicy(Builder b) {
        this.mode = b.mode;
        this.allowDuplicateProperties = b.allowDuplicateProperties;
        this.maxUrlLength = b.maxUrlLength;
        this.extraDeniedKeys = Collections.unmodifiableSet(new HashSet<>(b.extraDeniedKeys));
        this.extraAllowedKeys = Collections.unmodifiableSet(new HashSet<>(b.extraAllowedKeys));
    }

    public static ValidationPolicy defaults() {
        return new Builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public Mode mode() {
        return mode;
    }

    /**
     * Whether the same canonical property key may appear more than once.
     * Default false: drivers disagree on first-wins vs last-wins, so a
     * duplicate is a classic filter/driver parse-confusion vector and is
     * rejected unless explicitly tolerated.
     */
    public boolean allowDuplicateProperties() {
        return allowDuplicateProperties;
    }

    public int maxUrlLength() {
        return maxUrlLength;
    }

    /** Additional denied keys (canonical lowercase), applied in both modes. */
    public Set<String> extraDeniedKeys() {
        return extraDeniedKeys;
    }

    /** Additional allowed keys (canonical lowercase), used in STRICT_ALLOWLIST mode. */
    public Set<String> extraAllowedKeys() {
        return extraAllowedKeys;
    }

    public static final class Builder {
        private Mode mode = Mode.DENYLIST;
        private boolean allowDuplicateProperties = false;
        private int maxUrlLength = 4096;
        private final Set<String> extraDeniedKeys = new HashSet<>();
        private final Set<String> extraAllowedKeys = new HashSet<>();

        public Builder mode(Mode mode) {
            this.mode = mode;
            return this;
        }

        public Builder allowDuplicateProperties(boolean allow) {
            this.allowDuplicateProperties = allow;
            return this;
        }

        public Builder maxUrlLength(int maxUrlLength) {
            this.maxUrlLength = maxUrlLength;
            return this;
        }

        public Builder deny(String canonicalLowercaseKey) {
            extraDeniedKeys.add(canonicalLowercaseKey.toLowerCase(Locale.ROOT));
            return this;
        }

        public Builder allow(String canonicalLowercaseKey) {
            extraAllowedKeys.add(canonicalLowercaseKey.toLowerCase(Locale.ROOT));
            return this;
        }

        public ValidationPolicy build() {
            return new ValidationPolicy(this);
        }
    }
}
