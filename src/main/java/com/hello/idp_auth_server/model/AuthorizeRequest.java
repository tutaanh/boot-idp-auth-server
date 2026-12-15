package com.hello.idp_auth_server.model;

public record AuthorizeRequest(
        String responseType,
        String clientId,
        String redirectUri,
        String scope,
        String state,
        String nonce,
        String codeChallenge,
        String codeChallengeMethod) {
}
