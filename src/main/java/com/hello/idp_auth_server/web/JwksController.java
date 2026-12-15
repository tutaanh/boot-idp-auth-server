package com.hello.idp_auth_server.web;

import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.hello.idp_auth_server.crypto.SigningKeyStore;

@RestController
public class JwksController {

    private final SigningKeyStore signingKeyStore;

    public JwksController(SigningKeyStore signingKeyStore) {
        this.signingKeyStore = signingKeyStore;
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return signingKeyStore.jwksDocument();
    }
}
