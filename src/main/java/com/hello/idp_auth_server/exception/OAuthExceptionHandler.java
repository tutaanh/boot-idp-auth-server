package com.hello.idp_auth_server.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class OAuthExceptionHandler {

    @ExceptionHandler(OAuthException.class)
    public ResponseEntity<OAuthErrorResponse> handleOAuthException(OAuthException exception) {
        HttpStatus status = switch (exception.getError()) {
            case "invalid_client", "unauthorized_client" -> HttpStatus.UNAUTHORIZED;
            case "invalid_token" -> HttpStatus.UNAUTHORIZED;
            default -> HttpStatus.BAD_REQUEST;
        };
        return ResponseEntity.status(status).body(new OAuthErrorResponse(exception.getError(), exception.getMessage()));
    }

    public record OAuthErrorResponse(String error, String error_description) {
    }
}
