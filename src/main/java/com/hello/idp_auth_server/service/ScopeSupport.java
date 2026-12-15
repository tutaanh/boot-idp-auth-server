package com.hello.idp_auth_server.service;

public final class ScopeSupport {

    private static final String DEFAULT_SCOPE = "openid profile email";

    private ScopeSupport() {}

    public static String normalizeScope(String scope) {
        if (scope == null || scope.isBlank()) {
            return DEFAULT_SCOPE;
        }
        return scope.trim().replace('+', ' ');
    }
}
