package com.hello.idp_auth_server.web;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.hello.idp_auth_server.exception.OAuthException;
import com.hello.idp_auth_server.model.AccessTokenRecord;
import com.hello.idp_auth_server.service.AuthorizationService;

@RestController
public class UserInfoController {

    private final AuthorizationService authorizationService;

    public UserInfoController(AuthorizationService authorizationService) {
        this.authorizationService = authorizationService;
    }

    @GetMapping("/userinfo")
    public Map<String, Object> userInfo(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        String accessToken = extractBearerToken(authorization)
                .orElseThrow(() -> new OAuthException("invalid_token", "Missing or invalid Authorization header."));

        Optional<AccessTokenRecord> tokenRecord = authorizationService.findAccessToken(accessToken);
        if (tokenRecord.isEmpty()) {
            throw new OAuthException("invalid_token", "Access token is invalid or expired.");
        }

        Map<String, Object> response = new LinkedHashMap<>(tokenRecord.get().user().toUserInfoClaims());
        return response;
    }

    private static Optional<String> extractBearerToken(String authorizationHeader) {
        if (authorizationHeader == null || authorizationHeader.isBlank()) {
            return Optional.empty();
        }
        if (!authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return Optional.empty();
        }
        String token = authorizationHeader.substring(7).trim();
        return token.isBlank() ? Optional.empty() : Optional.of(token);
    }
}
