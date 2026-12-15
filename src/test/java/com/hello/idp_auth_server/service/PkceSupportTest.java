package com.hello.idp_auth_server.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class PkceSupportTest {

    /**
     * RFC 7636 Appendix B example pair.
     * Ref: https://datatracker.ietf.org/doc/html/rfc7636#appendix-B
     */
    private static final String RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void isValidS256Challenge_acceptsRfc7636AppendixBExample() {
        assertThat(PkceSupport.isValidS256Challenge(RFC_VERIFIER, RFC_CHALLENGE)).isTrue();
    }

    @Test
    void isValidS256Challenge_acceptsChallengeComputedLikeBootRbacClient() {
        // Mirrors com.hello.boot_rbac.sso.Pkce#challengeS256 — client creates, IdP verifies.
        String verifier = "local-client-verifier-value-0123456789abcdef";
        String challenge = challengeS256(verifier);

        assertThat(PkceSupport.isValidS256Challenge(verifier, challenge)).isTrue();
    }

    @Test
    void isValidS256Challenge_rejectsMismatchedChallenge() {
        assertThat(PkceSupport.isValidS256Challenge(RFC_VERIFIER, "not-the-right-challenge")).isFalse();
    }

    @Test
    void isValidS256Challenge_rejectsWrongVerifierForKnownChallenge() {
        assertThat(PkceSupport.isValidS256Challenge("different-verifier", RFC_CHALLENGE)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void isValidS256Challenge_rejectsBlankVerifier(String verifier) {
        assertThat(PkceSupport.isValidS256Challenge(verifier, RFC_CHALLENGE)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void isValidS256Challenge_rejectsBlankChallenge(String challenge) {
        assertThat(PkceSupport.isValidS256Challenge(RFC_VERIFIER, challenge)).isFalse();
    }

    /**
     * Same algorithm as boot-rbac {@code Pkce.challengeS256}: SHA-256 over US-ASCII,
     * then base64url without padding.
     */
    private static String challengeS256(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to create PKCE challenge", ex);
        }
    }
}
