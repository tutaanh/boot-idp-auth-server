package com.hello.idp_auth_server.service;

import java.security.SecureRandom;
import java.util.HexFormat;

public final class TokenGenerator {

    private static final SecureRandom RANDOM = new SecureRandom();

    private TokenGenerator() {
    }

    public static String authorizationCode() {
        return randomHex(32);
    }

    public static String accessToken() {
        return randomHex(48);
    }

    public static String refreshToken() {
        return randomHex(48);
    }

    private static String randomHex(int byteLength) {
        byte[] bytes = new byte[byteLength];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}
