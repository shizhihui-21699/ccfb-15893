package com.platform.security.jdbc;

/**
 * Driver-specific URL grammar. Implementations must be FAIL-CLOSED:
 * anything that cannot be fully and unambiguously parsed is a
 * JdbcUrlSecurityException, never a best-effort guess. A parse we get
 * wrong in the permissive direction is exactly the parser differential
 * an attacker is looking for.
 */
interface JdbcUrlParser {

    ParsedJdbcUrl parse(String url);
}
