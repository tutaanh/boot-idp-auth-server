package com.hello.idp_auth_server.model;

import java.time.Instant;

public record AuthorizationCodeRecord(
        String code,
        String clientId,
        String redirectUri,
        String scope,
        String codeChallenge,
        String codeChallengeMethod,
        String nonce,
        String state,
        UserProfile user,
        Instant expiresAt) {
}
