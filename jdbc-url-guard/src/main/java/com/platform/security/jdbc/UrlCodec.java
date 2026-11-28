package com.platform.security.jdbc;

import java.nio.charset.StandardCharsets;

/**
 * Percent-decoding used when canonicalizing URL property keys.
 *
 * Deliberately NOT java.net.URLDecoder: URLDecoder also turns '+' into a
 * space (form encoding), which the JDBC drivers do not do inside the
 * query part of a connection URL. Decoding more than the driver does
 * would create false positives; decoding less would create bypasses.
 * We decode %XX triplets only, as UTF-8, and leave malformed sequences
 * untouched (a driver that cannot decode them will not see a dangerous
 * key in them either, and the raw form is checked separately).
 */
final class UrlCodec {

    private UrlCodec() {
    }

    static String percentDecode(String s) {
        int n = s.length();
        StringBuilder out = null;
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < n
                    && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                if (out == null) {
                    out = new StringBuilder(n);
                    out.append(s, 0, i);
                }
                // Collect a run of consecutive %XX bytes and decode as UTF-8.
                int start = i;
                int count = 0;
                while (i + 2 < n && s.charAt(i) == '%'
                        && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                    count++;
                    i += 3;
                }
                byte[] bytes = new byte[count];
                for (int j = 0; j < count; j++) {
                    int hi = hexVal(s.charAt(start + j * 3 + 1));
                    int lo = hexVal(s.charAt(start + j * 3 + 2));
                    bytes[j] = (byte) ((hi << 4) | lo);
                }
                out.append(new String(bytes, StandardCharsets.UTF_8));
            } else {
                if (out != null) {
                    out.append(c);
                }
                i++;
            }
        }
        return out == null ? s : out.toString();
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return c - 'A' + 10;
    }
}
