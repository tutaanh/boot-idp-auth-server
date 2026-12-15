package com.hello.idp_auth_server.model;

import java.time.Instant;

public record AccessTokenRecord(String token, UserProfile user, Instant expiresAt) {
}
