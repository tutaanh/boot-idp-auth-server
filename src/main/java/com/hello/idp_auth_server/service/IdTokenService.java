package com.hello.idp_auth_server.service;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import org.springframework.stereotype.Service;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.crypto.SigningKeyStore;
import com.hello.idp_auth_server.model.UserProfile;

@Service
public class IdTokenService {

    private static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final IdpProperties properties;
    private final SigningKeyStore signingKeyStore;

    public IdTokenService(IdpProperties properties, SigningKeyStore signingKeyStore) {
        this.properties = properties;
        this.signingKeyStore = signingKeyStore;
    }

    public String createIdToken(UserProfile user, String clientId, String nonce) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusSeconds(properties.getAccessTokenTtlSeconds());

        String header = BASE64_URL_ENCODER.encodeToString(
                ("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + escapeJson(signingKeyStore.getKeyId()) + "\"}")
                        .getBytes(StandardCharsets.UTF_8));

        StringBuilder payloadBuilder = new StringBuilder();
        payloadBuilder.append('{');
        appendClaim(payloadBuilder, "sub", user.sub(), true);
        appendClaim(payloadBuilder, "email", user.email(), false);
        appendClaim(payloadBuilder, "name", user.name(), false);
        appendJsonArrayClaim(payloadBuilder, "roles", user.roles(), false);
        appendClaim(payloadBuilder, "iss", properties.getIssuer(), false);
        appendClaim(payloadBuilder, "aud", clientId, false);
        appendNumberClaim(payloadBuilder, "iat", issuedAt.getEpochSecond(), false);
        appendNumberClaim(payloadBuilder, "exp", expiresAt.getEpochSecond(), false);
        if (nonce != null && !nonce.isBlank()) {
            appendClaim(payloadBuilder, "nonce", nonce, false);
        }
        payloadBuilder.append('}');

        String payload = BASE64_URL_ENCODER.encodeToString(payloadBuilder.toString().getBytes(StandardCharsets.UTF_8));
        String signingInput = header + "." + payload;
        String signature = BASE64_URL_ENCODER.encodeToString(sign(signingInput));
        return signingInput + "." + signature;
    }

    private static void appendClaim(StringBuilder json, String name, String value, boolean first) {
        if (!first) {
            json.append(',');
        }
        json.append('"').append(name).append("\":\"").append(escapeJson(value)).append('"');
    }

    private static void appendNumberClaim(StringBuilder json, String name, long value, boolean first) {
        if (!first) {
            json.append(',');
        }
        json.append('"').append(name).append("\":").append(value);
    }

    private static void appendJsonArrayClaim(StringBuilder json, String name, List<String> values, boolean first) {
        if (!first) {
            json.append(',');
        }
        json.append('"').append(name).append("\":[");
        for (int index = 0; index < values.size(); index++) {
            if (index > 0) {
                json.append(',');
            }
            json.append('"').append(escapeJson(values.get(index))).append('"');
        }
        json.append(']');
    }

    private static String escapeJson(String value) {
        return value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"");
    }

    private byte[] sign(String signingInput) {
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(signingKeyStore.getPrivateKey());
            signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
            return signature.sign();
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to sign id_token", exception);
        }
    }
}
