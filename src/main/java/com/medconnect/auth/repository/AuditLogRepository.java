package com.medconnect.auth.repository;

import com.medconnect.auth.entity.AuditLog;
import com.medconnect.auth.enums.AuditAction;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.ZonedDateTime;
import java.util.List;
import java.util.UUID;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, UUID> {

    // ──────────────────────────────────────────
    // 🔍 FIND QUERIES
    // ──────────────────────────────────────────

    // Get full activity history for a user — paginated
    // Pagination means "give me page 1 with 20 items"
    // instead of loading ALL logs at once (could be millions!)
    Page<AuditLog> findByUserIdOrderByCreatedAtDesc(UUID userId, Pageable pageable);

    // Get recent failed login attempts for a specific IP
    // Used to detect brute force attacks from an IP address
    List<AuditLog> findByIpAddressAndActionAndSuccessFalseAndCreatedAtAfter(
            String ipAddress,
            AuditAction action,
            ZonedDateTime after
    );

    // Get recent failed attempts for a specific user
    // Used to decide whether to lock the account
    List<AuditLog> findByUserIdAndActionAndSuccessFalseAndCreatedAtAfter(
            UUID userId,
            AuditAction action,
            ZonedDateTime after
    );

    // ──────────────────────────────────────────
    // 📊 ANALYTICS QUERIES — for admin dashboard
    // ──────────────────────────────────────────

    // Count all login attempts (success + fail) in a time range
    // Used in admin security dashboard
    @Query("""
        SELECT COUNT(a) FROM AuditLog a
        WHERE a.action = :action
        AND a.createdAt BETWEEN :from AND :to
        """)
    long countByActionBetween(
            @Param("action") AuditAction action,
            @Param("from") ZonedDateTime from,
            @Param("to") ZonedDateTime to
    );

    // Find all suspicious IPs — those with many failed logins
    // Returns [ipAddress, failCount] pairs
    @Query("""
        SELECT a.ipAddress, COUNT(a) as failCount
        FROM AuditLog a
        WHERE a.action = 'LOGIN'
        AND a.success = false
        AND a.createdAt > :since
        GROUP BY a.ipAddress
        HAVING COUNT(a) >= :threshold
        ORDER BY failCount DESC
        """)
    List<Object[]> findSuspiciousIpAddresses(
            @Param("since") ZonedDateTime since,
            @Param("threshold") long threshold
    );

    // ──────────────────────────────────────────
    // 🧹 CLEANUP — keep audit table manageable
    // Compliance usually requires 1-2 years retention
    // ──────────────────────────────────────────

    @Query("SELECT COUNT(a) FROM AuditLog a WHERE a.createdAt < :cutoff")
    long countOldLogs(@Param("cutoff") ZonedDateTime cutoff);
}