package com.hello.idp_auth_server.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.model.AccessTokenRecord;
import com.hello.idp_auth_server.model.AuthorizationCodeRecord;
import com.hello.idp_auth_server.model.AuthorizeRequest;
import com.hello.idp_auth_server.model.UserProfile;

/**
 * <p>
 * This test covers the main behaviors of {@link AuthorizationService}:
 * - create — stores request fields, applies TTL, normalizes blank/+ scopes
 * - consume — one-time use, unknown code, expired code
 * - access tokens — issue + find, unknown/expired tokens
 * - purge — expired entries are removed on the next public call
 * </p>
 */
class AuthorizationServiceTest {

    private static final int CODE_TTL_SECONDS = 600;
    private static final int ACCESS_TOKEN_TTL_SECONDS = 3600;

    private AuthorizationService service;
    private UserProfile user;

    @BeforeEach
    void setUp() {
        IdpProperties properties = new IdpProperties();
        properties.setAuthorizationCodeTtlSeconds(CODE_TTL_SECONDS);
        properties.setAccessTokenTtlSeconds(ACCESS_TOKEN_TTL_SECONDS);
        service = new AuthorizationService(properties);
        user = new UserProfile(
                "user-1",
                "user@example.com",
                "Test User",
                "testuser",
                List.of("USER"),
                "Eng",
                "Engineering",
                10,
                "SC001",
                "Engineer",
                "555-0100");
    }

    @Test
    void createAuthorizationCode_storesRecordWithRequestFieldsAndTtl() {
        Instant before = Instant.now();
        AuthorizeRequest request = authorizeRequest("openid profile email offline_access");

        String code = service.createAuthorizationCode(request, user);
        Instant after = Instant.now();

        assertThat(code).isNotBlank();

        Optional<AuthorizationCodeRecord> consumed = service.consumeAuthorizationCode(code);
        assertThat(consumed).isPresent();

        AuthorizationCodeRecord record = consumed.get();
        assertThat(record.code()).isEqualTo(code);
        assertThat(record.clientId()).isEqualTo("litellm-test");
        assertThat(record.redirectUri()).isEqualTo("http://localhost:3000/auth/sso/callback");
        assertThat(record.scope()).isEqualTo("openid profile email offline_access");
        assertThat(record.codeChallenge()).isEqualTo("challenge-value");
        assertThat(record.codeChallengeMethod()).isEqualTo("S256");
        assertThat(record.nonce()).isEqualTo("test-nonce");
        assertThat(record.state()).isEqualTo("test-state");
        assertThat(record.user()).isEqualTo(user);
        assertThat(record.expiresAt()).isAfterOrEqualTo(before.plusSeconds(CODE_TTL_SECONDS));
        assertThat(record.expiresAt()).isBeforeOrEqualTo(after.plusSeconds(CODE_TTL_SECONDS));
    }

    @Test
    void createAuthorizationCode_normalizesBlankScopeToDefault() {
        AuthorizeRequest request = authorizeRequest("   ");

        String code = service.createAuthorizationCode(request, user);

        AuthorizationCodeRecord record = service.consumeAuthorizationCode(code).orElseThrow();
        assertThat(record.scope()).isEqualTo("openid profile email");
    }

    @Test
    void createAuthorizationCode_normalizesPlusSeparatedScope() {
        AuthorizeRequest request = authorizeRequest("openid+profile+email");

        String code = service.createAuthorizationCode(request, user);

        AuthorizationCodeRecord record = service.consumeAuthorizationCode(code).orElseThrow();
        assertThat(record.scope()).isEqualTo("openid profile email");
    }

    @Test
    void consumeAuthorizationCode_isOneTimeUse() {
        String code = service.createAuthorizationCode(authorizeRequest("openid"), user);

        assertThat(service.consumeAuthorizationCode(code)).isPresent();
        assertThat(service.consumeAuthorizationCode(code)).isEmpty();
    }

    @Test
    void consumeAuthorizationCode_returnsEmpty_forUnknownCode() {
        assertThat(service.consumeAuthorizationCode("missing-code")).isEmpty();
    }

    @Test
    void consumeAuthorizationCode_returnsEmpty_forExpiredCode() throws Exception {
        putAuthorizationCode("expired-code", Instant.now().minusSeconds(1));

        assertThat(service.consumeAuthorizationCode("expired-code")).isEmpty();
    }

    @Test
    void issueAccessToken_storesFindableTokenWithTtl() {
        Instant before = Instant.now();

        AccessTokenRecord issued = service.issueAccessToken(user);
        Instant after = Instant.now();

        assertThat(issued.token()).isNotBlank();
        assertThat(issued.user()).isEqualTo(user);
        assertThat(issued.expiresAt()).isAfterOrEqualTo(before.plusSeconds(ACCESS_TOKEN_TTL_SECONDS));
        assertThat(issued.expiresAt()).isBeforeOrEqualTo(after.plusSeconds(ACCESS_TOKEN_TTL_SECONDS));

        Optional<AccessTokenRecord> found = service.findAccessToken(issued.token());
        assertThat(found).contains(issued);
    }

    @Test
    void findAccessToken_returnsEmpty_forUnknownToken() {
        assertThat(service.findAccessToken("missing-token")).isEmpty();
    }

    @Test
    void findAccessToken_returnsEmpty_forExpiredToken() throws Exception {
        putAccessToken("expired-token", Instant.now().minusSeconds(1));

        assertThat(service.findAccessToken("expired-token")).isEmpty();
    }

    @Test
    void publicMethods_purgeExpiredEntries() throws Exception {
        putAuthorizationCode("stale-code", Instant.now().minus(1, ChronoUnit.MINUTES));
        putAccessToken("stale-token", Instant.now().minus(1, ChronoUnit.MINUTES));

        assertThat(authorizationCodes()).containsKey("stale-code");
        assertThat(accessTokens()).containsKey("stale-token");

        service.issueAccessToken(user);

        assertThat(authorizationCodes()).doesNotContainKey("stale-code");
        assertThat(accessTokens()).doesNotContainKey("stale-token");
    }

    private AuthorizeRequest authorizeRequest(String scope) {
        return new AuthorizeRequest(
                "code",
                "litellm-test",
                "http://localhost:3000/auth/sso/callback",
                scope,
                "test-state",
                "test-nonce",
                "challenge-value",
                "S256");
    }

    private void putAuthorizationCode(String code, Instant expiresAt) throws Exception {
        authorizationCodes().put(code, new AuthorizationCodeRecord(
                code,
                "litellm-test",
                "http://localhost:3000/auth/sso/callback",
                "openid",
                "challenge-value",
                "S256",
                "test-nonce",
                "test-state",
                user,
                expiresAt));
    }

    private void putAccessToken(String token, Instant expiresAt) throws Exception {
        accessTokens().put(token, new AccessTokenRecord(token, user, expiresAt));
    }

    @SuppressWarnings("unchecked")
    private Map<String, AuthorizationCodeRecord> authorizationCodes() throws Exception {
        Field field = AuthorizationService.class.getDeclaredField("authorizationCodes");
        field.setAccessible(true);
        return (Map<String, AuthorizationCodeRecord>) field.get(service);
    }

    @SuppressWarnings("unchecked")
    private Map<String, AccessTokenRecord> accessTokens() throws Exception {
        Field field = AuthorizationService.class.getDeclaredField("accessTokens");
        field.setAccessible(true);
        return (Map<String, AccessTokenRecord>) field.get(service);
    }
}
