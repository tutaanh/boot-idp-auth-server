package com.hello.idp_auth_server.web;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RootController {

    @GetMapping("/")
    public Map<String, Object> index() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("name", "boot-idp-auth-server");
        response.put("description", "Local OIDC-style IdP for CoReview SSO testing");
        response.put("endpoints", Map.of(
                "authorize", "GET /authorize",
                "token", "POST /token",
                "userinfo", "GET /userinfo",
                "jwks", "GET /.well-known/jwks.json"));
        response.put("defaultClientId", "litellm-test");
        response.put("defaultUser", Map.of(
                "email", "test@example.com",
                "password", "test123"));
        return response;
    }
}
