package com.medconnect.auth.security;

import com.medconnect.auth.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);

    // ──────────────────────────────────────────
    // Injected from application.yml
    // ──────────────────────────────────────────

    @Value("${app.jwt.secret}")
    private String jwtSecret;

    @Value("${app.jwt.access-token-expiry}")
    private long accessTokenExpiry;         // 15 minutes in ms

    @Value("${app.jwt.refresh-token-expiry}")
    private long refreshTokenExpiry;        // 7 days in ms

    private SecretKey signingKey;

    // ──────────────────────────────────────────
    // @PostConstruct runs ONCE after Spring
    // injects all dependencies — perfect for setup
    // ──────────────────────────────────────────

    @PostConstruct
    private void init() {
        // Convert the secret string into a cryptographic signing key
        // The key must be at least 256 bits (32 characters) for HS256
        this.signingKey = Keys.hmacShaKeyFor(
                jwtSecret.getBytes(StandardCharsets.UTF_8)
        );
        log.info("JWT Service initialized successfully");
    }

    // ──────────────────────────────────────────
    // 🎫 GENERATE ACCESS TOKEN
    // Short-lived (15 min) — used for every API request
    // Contains user identity and role
    // ──────────────────────────────────────────

    public String generateAccessToken(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("email", user.getEmail());
        claims.put("role", user.getRole().name());
        claims.put("firstName", user.getFirstName());
        claims.put("lastName", user.getLastName());
        claims.put("type", "ACCESS");

        return buildToken(claims, user.getId().toString(), accessTokenExpiry);
    }

    // ──────────────────────────────────────────
    // 🎫 GENERATE REFRESH TOKEN
    // Long-lived (7 days) — used only to get new access tokens
    // Contains minimal data — just user ID and type
    // ──────────────────────────────────────────

    public String generateRefreshToken(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("type", "REFRESH");

        return buildToken(claims, user.getId().toString(), refreshTokenExpiry);
    }

    // ──────────────────────────────────────────
    // 🔨 BUILD TOKEN — shared logic
    // ──────────────────────────────────────────

    private String buildToken(Map<String, Object> claims, String subject, long expiry) {
        long now = System.currentTimeMillis();

        return Jwts.builder()
                .claims(claims)
                .subject(subject)                               // User's UUID
                .issuedAt(new Date(now))                        // When token was created
                .expiration(new Date(now + expiry))             // When token expires
                .id(UUID.randomUUID().toString())               // Unique token ID (jti)
                .signWith(signingKey)                           // Sign with secret key
                .compact();
    }

    // ──────────────────────────────────────────
    // ✅ VALIDATE TOKEN
    // Returns true if token is valid, false otherwise
    // Never throws — always returns boolean
    // ──────────────────────────────────────────

    public boolean isTokenValid(String token) {
        try {
            extractAllClaims(token);
            return true;
        } catch (JwtException e) {
            log.warn("Invalid JWT token: {}", e.getMessage());
            return false;
        } catch (Exception e) {
            log.error("Unexpected error validating JWT: {}", e.getMessage());
            return false;
        }
    }

    // ──────────────────────────────────────────
    // 📖 EXTRACT DATA FROM TOKEN
    // ──────────────────────────────────────────

    public String extractUserId(String token) {
        return extractAllClaims(token).getSubject();
    }

    public String extractEmail(String token) {
        return extractAllClaims(token).get("email", String.class);
    }

    public String extractRole(String token) {
        return extractAllClaims(token).get("role", String.class);
    }

    public String extractTokenType(String token) {
        return extractAllClaims(token).get("type", String.class);
    }

    public Date extractExpiration(String token) {
        return extractAllClaims(token).getExpiration();
    }

    public boolean isAccessToken(String token) {
        return "ACCESS".equals(extractTokenType(token));
    }

    public boolean isRefreshToken(String token) {
        return "REFRESH".equals(extractTokenType(token));
    }

    public boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // ──────────────────────────────────────────
    // 🔑 EXTRACT ALL CLAIMS
    // This is where JWT signature verification happens!
    // If someone tampered with the token, this throws
    // ──────────────────────────────────────────

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)         // Verify signature using our secret key
                .build()
                .parseSignedClaims(token)       // Parse + verify in one step
                .getPayload();                  // Get the claims (data)
    }
}