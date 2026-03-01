package com.medconnect.auth.service;

import com.medconnect.auth.dto.request.*;
import com.medconnect.auth.dto.response.AuthResponse;
import com.medconnect.auth.entity.AuditLog;
import com.medconnect.auth.entity.RefreshToken;
import com.medconnect.auth.entity.User;
import com.medconnect.auth.enums.AccountStatus;
import com.medconnect.auth.enums.AuditAction;
import com.medconnect.auth.enums.AuthProvider;
import com.medconnect.auth.exception.AuthException;
import com.medconnect.auth.repository.AuditLogRepository;
import com.medconnect.auth.repository.RefreshTokenRepository;
import com.medconnect.auth.repository.UserRepository;
import com.medconnect.auth.security.JwtService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.ZonedDateTime;
import java.util.UUID;

@Service
@Transactional      // Every method runs in a database transaction
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCK_DURATION_MINUTES = 30;

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final AuditLogRepository auditLogRepository;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;

    @Value("${app.jwt.refresh-token-expiry}")
    private long refreshTokenExpiry;

    @Value("${app.jwt.access-token-expiry}")
    private long accessTokenExpiry;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            AuditLogRepository auditLogRepository,
            JwtService jwtService,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.auditLogRepository = auditLogRepository;
        this.jwtService = jwtService;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
    }

    // ──────────────────────────────────────────
    // 📝 REGISTER
    // ──────────────────────────────────────────

    public AuthResponse register(RegisterRequest request, HttpServletRequest httpRequest) {
        // 1. Check email not already taken
        if (userRepository.existsByEmail(request.getEmail())) {
            throw AuthException.emailAlreadyExists();
        }

        // 2. Build new user
        User user = User.builder()
                .firstName(request.getFirstName())
                .lastName(request.getLastName())
                .email(request.getEmail().toLowerCase().trim())
                .passwordHash(passwordEncoder.encode(request.getPassword()))
                .role(request.getRole())
                .provider(AuthProvider.LOCAL)
                .build();

        // 3. Generate email verification token
        user.setVerificationToken(UUID.randomUUID().toString());
        user.setVerificationTokenExpiry(ZonedDateTime.now().plusHours(24));

        // 4. Save user
        User savedUser = userRepository.save(user);

        // 5. TODO: Send verification email (Phase 5 — Notification Service)
        log.info("Verification token for {}: {}", savedUser.getEmail(),
                savedUser.getVerificationToken());

        // 6. Audit log
        saveAuditLog(savedUser, AuditAction.REGISTER, "User registered",
                httpRequest, true);

        // 7. Generate tokens
        return buildAuthResponse(savedUser, httpRequest);
    }

    // ──────────────────────────────────────────
    // 🔑 LOGIN
    // ──────────────────────────────────────────

    public AuthResponse login(LoginRequest request, HttpServletRequest httpRequest) {
        String ip = extractIpAddress(httpRequest);

        // 1. Find user — use vague error to prevent email enumeration attacks
        User user = userRepository.findByEmail(request.getEmail().toLowerCase().trim())
                .orElseThrow(AuthException::invalidCredentials);

        // 2. Check account is not locked
        if (user.isLocked()) {
            long minutesRemaining = java.time.Duration.between(
                    ZonedDateTime.now(), user.getLockedUntil()
            ).toMinutes();
            saveAuditLog(user, AuditAction.LOGIN_FAILED,
                    "Login attempt on locked account", httpRequest, false);
            throw AuthException.accountLocked(minutesRemaining);
        }

        // 3. Verify password
        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            handleFailedLoginAttempt(user, httpRequest);
            throw AuthException.invalidCredentials();
        }

        // 4. Check account status
        if (!user.isActive() && user.getStatus() != AccountStatus.PENDING_VERIFICATION) {
            throw AuthException.accountNotActive();
        }

        // 5. Reset failed login attempts on successful login
        user.resetFailedLoginAttempts();

        // 6. Update last login info
        user.setLastLoginAt(ZonedDateTime.now());
        user.setLastLoginIp(ip);
        userRepository.save(user);

        // 7. Audit log
        saveAuditLog(user, AuditAction.LOGIN, "Successful login", httpRequest, true);

        // 8. Build and return tokens
        return buildAuthResponse(user, httpRequest);
    }

    // ──────────────────────────────────────────
    // 🔄 REFRESH TOKEN
    // ──────────────────────────────────────────

    public AuthResponse refreshToken(RefreshTokenRequest request,
                                     HttpServletRequest httpRequest) {
        String token = request.getRefreshToken();

        // 1. Validate JWT structure
        if (!jwtService.isTokenValid(token) || !jwtService.isRefreshToken(token)) {
            throw AuthException.invalidToken();
        }

        // 2. Find token in database
        RefreshToken refreshToken = refreshTokenRepository.findByToken(token)
                .orElseThrow(AuthException::invalidToken);

        // 3. Check token is still valid
        if (!refreshToken.isValid()) {
            throw AuthException.tokenExpired();
        }

        // 4. Get the user
        User user = refreshToken.getUser();

        // 5. Revoke old refresh token (rotation — security best practice!)
        refreshToken.revoke();
        refreshTokenRepository.save(refreshToken);

        // 6. Audit log
        saveAuditLog(user, AuditAction.TOKEN_REFRESH,
                "Access token refreshed", httpRequest, true);

        // 7. Issue new tokens
        return buildAuthResponse(user, httpRequest);
    }

    // ──────────────────────────────────────────
    // 🚪 LOGOUT
    // ──────────────────────────────────────────

    public void logout(String refreshToken, HttpServletRequest httpRequest, User currentUser) {
        // Revoke the specific refresh token
        refreshTokenRepository.revokeByToken(refreshToken, ZonedDateTime.now());

        // Audit log
        saveAuditLog(currentUser, AuditAction.LOGOUT,
                "User logged out", httpRequest, true);
    }

    // ──────────────────────────────────────────
    // 🚪 LOGOUT ALL DEVICES
    // ──────────────────────────────────────────

    public void logoutAllDevices(User currentUser, HttpServletRequest httpRequest) {
        refreshTokenRepository.revokeAllByUserId(
                currentUser.getId(), ZonedDateTime.now()
        );
        saveAuditLog(currentUser, AuditAction.LOGOUT,
                "Logged out from all devices", httpRequest, true);
    }

    // ──────────────────────────────────────────
    // ✉️ VERIFY EMAIL
    // ──────────────────────────────────────────

    public void verifyEmail(String token, HttpServletRequest httpRequest) {
        User user = userRepository.findByVerificationToken(token)
                .orElseThrow(AuthException::invalidToken);

        // Check token not expired
        if (user.getVerificationTokenExpiry().isBefore(ZonedDateTime.now())) {
            throw AuthException.tokenExpired();
        }

        // Activate account
        user.setEmailVerified(true);
        user.setStatus(AccountStatus.ACTIVE);
        user.setVerificationToken(null);
        user.setVerificationTokenExpiry(null);
        userRepository.save(user);

        saveAuditLog(user, AuditAction.EMAIL_VERIFIED,
                "Email verified", httpRequest, true);
    }

    // ──────────────────────────────────────────
    // 🔒 FORGOT PASSWORD
    // ──────────────────────────────────────────

    public void forgotPassword(ForgotPasswordRequest request,
                               HttpServletRequest httpRequest) {
        // Always return success — prevents email enumeration!
        // Attacker can't tell if email exists or not
        userRepository.findByEmail(request.getEmail().toLowerCase().trim())
                .ifPresent(user -> {
                    user.setResetToken(UUID.randomUUID().toString());
                    user.setResetTokenExpiry(ZonedDateTime.now().plusMinutes(15));
                    userRepository.save(user);

                    // TODO: Send reset email (Phase 5)
                    log.info("Reset token for {}: {}", user.getEmail(),
                            user.getResetToken());

                    saveAuditLog(user, AuditAction.PASSWORD_RESET_REQUESTED,
                            "Password reset requested", httpRequest, true);
                });
    }

    // ──────────────────────────────────────────
    // 🔑 RESET PASSWORD
    // ──────────────────────────────────────────

    public void resetPassword(ResetPasswordRequest request,
                              HttpServletRequest httpRequest) {
        User user = userRepository.findByResetToken(request.getToken())
                .orElseThrow(AuthException::invalidToken);

        if (user.getResetTokenExpiry().isBefore(ZonedDateTime.now())) {
            throw AuthException.tokenExpired();
        }

        // Update password
        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword()));
        user.setResetToken(null);
        user.setResetTokenExpiry(null);
        userRepository.save(user);

        // Revoke ALL refresh tokens — security best practice
        // If password was reset, all existing sessions are invalid
        refreshTokenRepository.revokeAllByUserId(user.getId(), ZonedDateTime.now());

        saveAuditLog(user, AuditAction.PASSWORD_RESET_COMPLETED,
                "Password reset completed", httpRequest, true);
    }

    // ──────────────────────────────────────────
    // 🔨 PRIVATE HELPERS
    // ──────────────────────────────────────────

    private AuthResponse buildAuthResponse(User user, HttpServletRequest request) {
        // Generate tokens
        String accessToken = jwtService.generateAccessToken(user);
        String refreshTokenStr = jwtService.generateRefreshToken(user);

        // Save refresh token to database
        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .token(refreshTokenStr)
                .deviceInfo(request.getHeader("X-Device-Info"))
                .ipAddress(extractIpAddress(request))
                .expiresAt(ZonedDateTime.now().plusSeconds(refreshTokenExpiry / 1000))
                .build();
        refreshTokenRepository.save(refreshToken);

        // Build response
        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshTokenStr)
                .tokenType("Bearer")
                .expiresIn(accessTokenExpiry / 1000)
                .user(AuthResponse.UserInfo.builder()
                        .id(user.getId().toString())
                        .email(user.getEmail())
                        .firstName(user.getFirstName())
                        .lastName(user.getLastName())
                        .role(user.getRole())
                        .emailVerified(user.isEmailVerified())
                        .twoFactorEnabled(user.getTwoFactorEnabled())
                        .build())
                .build();
    }

    private void handleFailedLoginAttempt(User user, HttpServletRequest request) {
        user.incrementFailedLoginAttempts();

        if (user.getFailedLoginAttempts() >= MAX_FAILED_ATTEMPTS) {
            user.setLockedUntil(
                    ZonedDateTime.now().plusMinutes(LOCK_DURATION_MINUTES)
            );
            saveAuditLog(user, AuditAction.ACCOUNT_LOCKED,
                    "Account locked after " + MAX_FAILED_ATTEMPTS + " failed attempts",
                    request, false);
            log.warn("Account locked for user: {}", user.getEmail());
        } else {
            saveAuditLog(user, AuditAction.LOGIN_FAILED,
                    "Failed login attempt " + user.getFailedLoginAttempts(),
                    request, false);
        }

        userRepository.save(user);
    }

    private void saveAuditLog(User user, AuditAction action,
                              String description, HttpServletRequest request,
                              boolean success) {
        AuditLog log = AuditLog.builder()
                .user(user)
                .action(action)
                .description(description)
                .ipAddress(extractIpAddress(request))
                .userAgent(request.getHeader("User-Agent"))
                .success(success)
                .build();
        auditLogRepository.save(log);
    }

    private String extractIpAddress(HttpServletRequest request) {
        // Check for proxy/load balancer headers first
        String ip = request.getHeader("X-Forwarded-For");
        if (ip == null || ip.isEmpty() || "unknown".equalsIgnoreCase(ip)) {
            ip = request.getHeader("X-Real-IP");
        }
        if (ip == null || ip.isEmpty() || "unknown".equalsIgnoreCase(ip)) {
            ip = request.getRemoteAddr();
        }
        // X-Forwarded-For can contain multiple IPs — take the first one
        if (ip != null && ip.contains(",")) {
            ip = ip.split(",")[0].trim();
        }
        return ip;
    }
}