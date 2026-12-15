package com.hello.idp_auth_server.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public final class PkceSupport {

    private PkceSupport() {
    }

    public static boolean isValidS256Challenge(String codeVerifier, String codeChallenge) {
        if (codeVerifier == null || codeVerifier.isBlank() || codeChallenge == null || codeChallenge.isBlank()) {
            return false;
        }

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            String computed = Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
            return computed.equals(codeChallenge);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is required for PKCE", exception);
        }
    }
}
