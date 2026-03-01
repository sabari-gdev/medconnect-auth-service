package com.medconnect.auth.repository;

import com.medconnect.auth.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.ZonedDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    // ──────────────────────────────────────────
    // 🔍 FIND QUERIES
    // ──────────────────────────────────────────

    // Used when client sends refresh token to get new access token
    Optional<RefreshToken> findByToken(String token);

    // Get all active sessions for a user
    // Used in "manage devices" screen
    List<RefreshToken> findByUserIdAndRevokedFalse(UUID userId);

    // ──────────────────────────────────────────
    // ✏️ REVOKE QUERIES
    // ──────────────────────────────────────────

    // Logout from current device — revoke specific token
    @Modifying
    @Query("""
        UPDATE RefreshToken rt
        SET rt.revoked = true,
            rt.revokedAt = :now
        WHERE rt.token = :token
        """)
    int revokeByToken(@Param("token") String token, @Param("now") ZonedDateTime now);

    // Logout from ALL devices — revoke every token for this user
    // Used when password is changed or account is compromised
    @Modifying
    @Query("""
        UPDATE RefreshToken rt
        SET rt.revoked = true,
            rt.revokedAt = :now
        WHERE rt.user.id = :userId
        AND rt.revoked = false
        """)
    int revokeAllByUserId(@Param("userId") UUID userId, @Param("now") ZonedDateTime now);

    // ──────────────────────────────────────────
    // 🧹 CLEANUP QUERIES — run by scheduled jobs
    // ──────────────────────────────────────────

    // Delete tokens that are expired OR revoked older than 30 days
    // Keeps the refresh_tokens table clean and small
    @Modifying
    @Query("""
        DELETE FROM RefreshToken rt
        WHERE rt.expiresAt < :now
        OR (rt.revoked = true AND rt.revokedAt < :cutoff)
        """)
    int deleteExpiredAndRevokedTokens(
            @Param("now") ZonedDateTime now,
            @Param("cutoff") ZonedDateTime cutoff
    );

    // Count active sessions for a user
    // If user has too many devices, we can enforce a limit
    @Query("""
        SELECT COUNT(rt) FROM RefreshToken rt
        WHERE rt.user.id = :userId
        AND rt.revoked = false
        AND rt.expiresAt > :now
        """)
    long countActiveSessionsByUserId(
            @Param("userId") UUID userId,
            @Param("now") ZonedDateTime now
    );
}