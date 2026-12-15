package com.hello.idp_auth_server.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.json.JacksonJsonParser;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.crypto.SigningKeyStore;
import com.hello.idp_auth_server.model.UserProfile;

class IdTokenServiceTest {

    private static final JacksonJsonParser JSON_PARSER = new JacksonJsonParser();
    private static final int ACCESS_TOKEN_TTL_SECONDS = 3600;
    private static final String ISSUER = "http://localhost:9014";
    private static final String KEY_ID = "test-signing-key";
    private static final String CLIENT_ID = "litellm-test";

    private IdTokenService idTokenService;
    private SigningKeyStore signingKeyStore;
    private UserProfile user;

    @BeforeEach
    void setUp() {
        IdpProperties properties = new IdpProperties();
        properties.setIssuer(ISSUER);
        properties.setSigningKeyId(KEY_ID);
        properties.setAccessTokenTtlSeconds(ACCESS_TOKEN_TTL_SECONDS);

        signingKeyStore = new SigningKeyStore(properties);
        idTokenService = new IdTokenService(properties, signingKeyStore);
        user = new UserProfile(
                "user-1",
                "user@example.com",
                "Test User",
                "testuser",
                List.of("USER", "ADMIN"),
                "Eng",
                "Engineering",
                10,
                "SC001",
                "Engineer",
                "555-0100");
    }

    @Test
    void createIdToken_returnsThreePartJwt() {
        String jwt = idTokenService.createIdToken(user, CLIENT_ID, "nonce-1");

        assertThat(jwt.split("\\.")).hasSize(3);
    }

    @Test
    void createIdToken_setsRs256HeaderWithKid() throws Exception {
        String jwt = idTokenService.createIdToken(user, CLIENT_ID, "nonce-1");

        Map<String, Object> header = decodeJson(jwt.split("\\.")[0]);
        assertThat(header)
                .containsEntry("alg", "RS256")
                .containsEntry("typ", "JWT")
                .containsEntry("kid", KEY_ID);
    }

    @Test
    void createIdToken_includesStandardClaimsAndNonce() throws Exception {
        Instant before = Instant.now();
        String jwt = idTokenService.createIdToken(user, CLIENT_ID, "nonce-1");
        Instant after = Instant.now();

        Map<String, Object> claims = decodeJson(jwt.split("\\.")[1]);
        assertThat(claims)
                .containsEntry("sub", "user-1")
                .containsEntry("email", "user@example.com")
                .containsEntry("name", "Test User")
                .containsEntry("iss", ISSUER)
                .containsEntry("aud", CLIENT_ID)
                .containsEntry("nonce", "nonce-1");
        assertThat(claims.get("roles")).isEqualTo(List.of("USER", "ADMIN"));

        long iat = ((Number) claims.get("iat")).longValue();
        long exp = ((Number) claims.get("exp")).longValue();
        assertThat(iat).isBetween(before.getEpochSecond(), after.getEpochSecond());
        assertThat(exp).isEqualTo(iat + ACCESS_TOKEN_TTL_SECONDS);
    }

    @Test
    void createIdToken_omitsNonce_whenNullOrBlank() throws Exception {
        Map<String, Object> withoutNonce = decodeJson(
                idTokenService.createIdToken(user, CLIENT_ID, null).split("\\.")[1]);
        Map<String, Object> withBlankNonce = decodeJson(
                idTokenService.createIdToken(user, CLIENT_ID, "  ").split("\\.")[1]);

        assertThat(withoutNonce).doesNotContainKey("nonce");
        assertThat(withBlankNonce).doesNotContainKey("nonce");
    }

    @Test
    void createIdToken_escapesSpecialCharactersInClaims() throws Exception {
        UserProfile specialUser = new UserProfile(
                "user\"1\\",
                "quote\"@example.com",
                "Name \"with\" \\slash",
                "testuser",
                List.of("ROLE\"A", "ROLE\\B"),
                "",
                "",
                null,
                "",
                "",
                "");

        Map<String, Object> claims = decodeJson(
                idTokenService.createIdToken(specialUser, CLIENT_ID, "nonce").split("\\.")[1]);

        assertThat(claims)
                .containsEntry("sub", "user\"1\\")
                .containsEntry("email", "quote\"@example.com")
                .containsEntry("name", "Name \"with\" \\slash");
        assertThat(claims.get("roles")).isEqualTo(List.of("ROLE\"A", "ROLE\\B"));
    }

    @Test
    void createIdToken_signatureVerifiesWithSigningPublicKey() throws Exception {
        String jwt = idTokenService.createIdToken(user, CLIENT_ID, "nonce-1");

        assertThat(verifyRs256(jwt)).isTrue();
    }

    private Map<String, Object> decodeJson(String base64UrlSegment) {
        String json = new String(Base64.getUrlDecoder().decode(base64UrlSegment), StandardCharsets.UTF_8);
        return JSON_PARSER.parseMap(json);
    }

    private boolean verifyRs256(String jwt) throws Exception {
        String[] parts = jwt.split("\\.");
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(signingKeyStore.getPublicKey());
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
        return verifier.verify(Base64.getUrlDecoder().decode(parts[2]));
    }
}
