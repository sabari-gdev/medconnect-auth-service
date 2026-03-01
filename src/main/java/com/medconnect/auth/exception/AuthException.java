package com.medconnect.auth.exception;

import org.springframework.http.HttpStatus;

public class AuthException extends RuntimeException {
    private final HttpStatus status;

    public AuthException(String message, HttpStatus status) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() {
        return status;
    }

    // ── Common auth exceptions as static factory methods ──

    public static AuthException emailAlreadyExists() {
        return new AuthException("Email already registered", HttpStatus.CONFLICT);
    }

    public static AuthException invalidCredentials() {
        return new AuthException("Invalid email or password", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException accountLocked(long minutesRemaining) {
        return new AuthException(
                "Account locked. Try again in " + minutesRemaining + " minutes",
                HttpStatus.LOCKED
        );
    }

    public static AuthException accountNotActive() {
        return new AuthException("Account is not active", HttpStatus.FORBIDDEN);
    }

    public static AuthException emailNotVerified() {
        return new AuthException(
                "Please verify your email before logging in",
                HttpStatus.FORBIDDEN
        );
    }

    public static AuthException invalidToken() {
        return new AuthException("Invalid or expired token", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException tokenExpired() {
        return new AuthException("Token has expired", HttpStatus.UNAUTHORIZED);
    }

    public static AuthException userNotFound() {
        return new AuthException("User not found", HttpStatus.NOT_FOUND);
    }
}
