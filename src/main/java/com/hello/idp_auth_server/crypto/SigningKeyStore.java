package com.hello.idp_auth_server.crypto;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

import com.hello.idp_auth_server.config.IdpProperties;

@Component
public class SigningKeyStore {

    private static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final String keyId;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    public SigningKeyStore(IdpProperties properties) {
        this.keyId = properties.getSigningKeyId();
        KeyPair keyPair = loadOrGenerateKeyPair(properties);
        this.privateKey = keyPair.getPrivate();
        this.publicKey = keyPair.getPublic();
    }

    public String getKeyId() {
        return keyId;
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public Map<String, Object> jwksDocument() {
        RSAPublicKey rsaPublicKey = (RSAPublicKey) publicKey;
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("use", "sig");
        jwk.put("alg", "RS256");
        jwk.put("kid", keyId);
        jwk.put("n", BASE64_URL_ENCODER.encodeToString(toUnsignedBytes(rsaPublicKey.getModulus())));
        jwk.put("e", BASE64_URL_ENCODER.encodeToString(toUnsignedBytes(rsaPublicKey.getPublicExponent())));

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("keys", List.of(jwk));
        return document;
    }

    private static KeyPair loadOrGenerateKeyPair(IdpProperties properties) {
        String privateKeyPem = properties.getSigningPrivateKeyPem();
        String publicKeyPem = properties.getSigningPublicKeyPem();

        if (privateKeyPem != null && !privateKeyPem.isBlank()) {
            try {
                PrivateKey privateKey = loadPrivateKey(privateKeyPem);
                PublicKey publicKey = publicKeyPem != null && !publicKeyPem.isBlank()
                        ? loadPublicKey(publicKeyPem)
                        : derivePublicKey(privateKey);
                return new KeyPair(publicKey, privateKey);
            } catch (Exception exception) {
                throw new IllegalStateException("Failed to load configured signing key", exception);
            }
        }

        return generateKeyPair();
    }

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to generate RSA signing key pair", exception);
        }
    }

    private static PrivateKey loadPrivateKey(String pem) throws Exception {
        byte[] encoded = decodePem(pem);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }

    private static PublicKey loadPublicKey(String pem) throws Exception {
        byte[] encoded = decodePem(pem);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
    }

    private static PublicKey derivePublicKey(PrivateKey privateKey) throws Exception {
        if (!(privateKey instanceof java.security.interfaces.RSAPrivateCrtKey rsaPrivateKey)) {
            throw new IllegalStateException("Configured private key must be an RSA key");
        }

        var publicSpec = new java.security.spec.RSAPublicKeySpec(
                rsaPrivateKey.getModulus(),
                rsaPrivateKey.getPublicExponent());
        return KeyFactory.getInstance("RSA").generatePublic(publicSpec);
    }

    private static byte[] decodePem(String pem) {
        String normalized = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(normalized.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return bytes;
    }
}
