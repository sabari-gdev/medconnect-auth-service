package com.medconnect.auth.controller;

import com.medconnect.auth.dto.request.*;
import com.medconnect.auth.dto.response.AuthResponse;
import com.medconnect.auth.entity.User;
import com.medconnect.auth.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    // ──────────────────────────────────────────
    // 📝 POST /api/v1/auth/register
    // ──────────────────────────────────────────

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest httpRequest
    ) {
        AuthResponse response = authService.register(request, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    // ──────────────────────────────────────────
    // 🔑 POST /api/v1/auth/login
    // ──────────────────────────────────────────

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {
        AuthResponse response = authService.login(request, httpRequest);
        return ResponseEntity.ok(response);
    }

    // ──────────────────────────────────────────
    // 🔄 POST /api/v1/auth/refresh
    // ──────────────────────────────────────────

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(
            @Valid @RequestBody RefreshTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        AuthResponse response = authService.refreshToken(request, httpRequest);
        return ResponseEntity.ok(response);
    }

    // ──────────────────────────────────────────
    // 🚪 POST /api/v1/auth/logout
    // ──────────────────────────────────────────

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @Valid @RequestBody LogoutRequest request,
            HttpServletRequest httpRequest,
            @AuthenticationPrincipal User currentUser
    ) {
        authService.logout(request.getRefreshToken(), httpRequest, currentUser);
        return ResponseEntity.ok(Map.of("message", "Logged out successfully"));
    }

    // ──────────────────────────────────────────
    // 🚪 POST /api/v1/auth/logout-all
    // ──────────────────────────────────────────

    @PostMapping("/logout-all")
    public ResponseEntity<Map<String, String>> logoutAll(
            HttpServletRequest httpRequest,
            @AuthenticationPrincipal User currentUser
    ) {
        authService.logoutAllDevices(currentUser, httpRequest);
        return ResponseEntity.ok(Map.of("message", "Logged out from all devices"));
    }

    // ──────────────────────────────────────────
    // ✉️ GET /api/v1/auth/verify-email?token=xxx
    // ──────────────────────────────────────────

    @GetMapping("/verify-email")
    public ResponseEntity<Map<String, String>> verifyEmail(
            @RequestParam String token,
            HttpServletRequest httpRequest
    ) {
        authService.verifyEmail(token, httpRequest);
        return ResponseEntity.ok(Map.of("message", "Email verified successfully"));
    }

    // ──────────────────────────────────────────
    // 🔒 POST /api/v1/auth/forgot-password
    // ──────────────────────────────────────────

    @PostMapping("/forgot-password")
    public ResponseEntity<Map<String, String>> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request,
            HttpServletRequest httpRequest
    ) {
        authService.forgotPassword(request, httpRequest);
        // Always return 200 — prevents email enumeration
        return ResponseEntity.ok(Map.of(
                "message", "If that email exists, a reset link has been sent"
        ));
    }

    // ──────────────────────────────────────────
    // 🔑 POST /api/v1/auth/reset-password
    // ──────────────────────────────────────────

    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, String>> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request,
            HttpServletRequest httpRequest
    ) {
        authService.resetPassword(request, httpRequest);
        return ResponseEntity.ok(Map.of("message", "Password reset successfully"));
    }

    // ──────────────────────────────────────────
    // 🏥 GET /api/v1/auth/health  (quick sanity check)
    // ──────────────────────────────────────────

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of("status", "Auth service is running"));
    }
}