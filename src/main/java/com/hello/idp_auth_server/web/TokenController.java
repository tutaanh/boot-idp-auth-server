package com.hello.idp_auth_server.web;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.exception.OAuthException;
import com.hello.idp_auth_server.model.AccessTokenRecord;
import com.hello.idp_auth_server.model.AuthorizationCodeRecord;
import com.hello.idp_auth_server.service.AuthorizationService;
import com.hello.idp_auth_server.service.ClientRegistry;
import com.hello.idp_auth_server.service.IdTokenService;
import com.hello.idp_auth_server.service.PkceSupport;
import com.hello.idp_auth_server.service.TokenGenerator;

@RestController
public class TokenController {

    private static final Logger log = LoggerFactory.getLogger(TokenController.class);

    private final AuthorizationService authorizationService;
    private final ClientRegistry clientRegistry;
    private final IdpProperties properties;
    private final IdTokenService idTokenService;

    public TokenController(
            AuthorizationService authorizationService,
            ClientRegistry clientRegistry,
            IdpProperties properties,
            IdTokenService idTokenService) {
        this.authorizationService = authorizationService;
        this.clientRegistry = clientRegistry;
        this.properties = properties;
        this.idTokenService = idTokenService;
    }

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Map<String, Object> token(
            @RequestParam("grant_type") String grantType,
            @RequestParam("code") String code,
            @RequestParam("redirect_uri") String redirectUri,
            @RequestParam("client_id") String clientId,
            @RequestParam("code_verifier") String codeVerifier) {
        log.debug(
                "[POST /token] grantType={} clientId={} redirectUri={} codePresent={} verifierPresent={}",
                grantType,
                clientId,
                redirectUri,
                StringUtils.hasText(code),
                StringUtils.hasText(codeVerifier));

        if (!"authorization_code".equals(grantType)) {
            log.debug("[POST /token] unsupported grant_type={}", grantType);
            throw new OAuthException("unsupported_grant_type", "Only authorization_code is supported.");
        }
        if (!StringUtils.hasText(code)
                || !StringUtils.hasText(redirectUri)
                || !StringUtils.hasText(clientId)
                || !StringUtils.hasText(codeVerifier)) {
            log.debug("[POST /token] missing required parameters");
            throw new OAuthException("invalid_request", "Missing required token request parameters.");
        }
        if (clientRegistry.findClient(clientId).isEmpty()) {
            log.debug("[POST /token] unknown client_id={}", clientId);
            throw new OAuthException("invalid_client", "Unknown client_id.");
        }

        Optional<AuthorizationCodeRecord> authorizationCode = authorizationService.consumeAuthorizationCode(code);
        if (authorizationCode.isEmpty()) {
            log.debug("[POST /token] authorization code invalid or expired");
            throw new OAuthException("invalid_grant", "Authorization code is invalid or expired.");
        }

        AuthorizationCodeRecord record = authorizationCode.get();
        log.debug(
                "[POST /token] consumed code for clientId={} redirectUri={} scope={} sub={} noncePresent={}",
                record.clientId(),
                record.redirectUri(),
                record.scope(),
                record.user().sub(),
                record.nonce() != null && !record.nonce().isBlank());

        if (!record.clientId().equals(clientId)) {
            log.debug(
                    "[POST /token] client_id mismatch expected={} actual={}",
                    record.clientId(),
                    clientId);
            throw new OAuthException("invalid_grant", "client_id does not match the authorization code.");
        }
        if (!record.redirectUri().equals(redirectUri)) {
            log.debug(
                    "[POST /token] redirect_uri mismatch expected={} actual={}",
                    record.redirectUri(),
                    redirectUri);
            throw new OAuthException("invalid_grant", "redirect_uri does not match the authorization code.");
        }
        if (!PkceSupport.isValidS256Challenge(codeVerifier, record.codeChallenge())) {
            log.debug("[POST /token] PKCE verification failed");
            throw new OAuthException("invalid_grant", "PKCE verification failed.");
        }
        log.debug("[POST /token] PKCE ok");

        AccessTokenRecord accessToken = authorizationService.issueAccessToken(record.user());
        String idToken = idTokenService.createIdToken(record.user(), clientId, record.nonce());
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", accessToken.token());
        response.put("token_type", "Bearer");
        response.put("expires_in", properties.getAccessTokenTtlSeconds());
        response.put("id_token", idToken);
        response.put("scope", record.scope());
        response.put("refresh_token", TokenGenerator.refreshToken());

        log.debug(
                "[POST /token] success sub={} expiresIn={} accessTokenPresent={} idTokenPresent={}",
                record.user().sub(),
                properties.getAccessTokenTtlSeconds(),
                accessToken.token() != null && !accessToken.token().isBlank(),
                idToken != null && !idToken.isBlank());
        return response;
    }
}
