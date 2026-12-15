package com.hello.idp_auth_server.service;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.model.AccessTokenRecord;
import com.hello.idp_auth_server.model.AuthorizationCodeRecord;
import com.hello.idp_auth_server.model.AuthorizeRequest;
import com.hello.idp_auth_server.model.UserProfile;

@Service
public class AuthorizationService {

    private final IdpProperties properties;
    private final Map<String, AuthorizationCodeRecord> authorizationCodes = new ConcurrentHashMap<>();
    private final Map<String, AccessTokenRecord> accessTokens = new ConcurrentHashMap<>();

    public AuthorizationService(IdpProperties properties) {
        this.properties = properties;
    }

    public String createAuthorizationCode(AuthorizeRequest request, UserProfile user) {
        purgeExpiredEntries();

        String code = TokenGenerator.authorizationCode();
        Instant expiresAt = Instant.now().plusSeconds(properties.getAuthorizationCodeTtlSeconds());
        authorizationCodes.put(code, new AuthorizationCodeRecord(
                code,
                request.clientId(),
                request.redirectUri(),
                ScopeSupport.normalizeScope(request.scope()),
                request.codeChallenge(),
                request.codeChallengeMethod(),
                request.nonce(),
                request.state(),
                user,
                expiresAt));
        return code;
    }

    public Optional<AuthorizationCodeRecord> consumeAuthorizationCode(String code) {
        purgeExpiredEntries();
        AuthorizationCodeRecord record = authorizationCodes.remove(code);
        if (record == null || record.expiresAt().isBefore(Instant.now())) {
            return Optional.empty();
        }
        return Optional.of(record);
    }

    public AccessTokenRecord issueAccessToken(UserProfile user) {
        purgeExpiredEntries();

        String token = TokenGenerator.accessToken();
        Instant expiresAt = Instant.now().plusSeconds(properties.getAccessTokenTtlSeconds());
        AccessTokenRecord record = new AccessTokenRecord(token, user, expiresAt);
        accessTokens.put(token, record);
        return record;
    }

    public Optional<AccessTokenRecord> findAccessToken(String token) {
        purgeExpiredEntries();
        AccessTokenRecord record = accessTokens.get(token);
        if (record == null || record.expiresAt().isBefore(Instant.now())) {
            return Optional.empty();
        }
        return Optional.of(record);
    }

    /**
     * Remove auth codes and access tokens whose expiresAt is in the past.
     * Purge is about garbage collection, not correctness of a single lookup.
     */
    private void purgeExpiredEntries() {
        Instant now = Instant.now();
        authorizationCodes.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
        accessTokens.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
    }
}
