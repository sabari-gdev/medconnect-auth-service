package com.medconnect.auth.repository;

import com.medconnect.auth.entity.User;
import com.medconnect.auth.enums.AccountStatus;
import com.medconnect.auth.enums.AuthProvider;
import com.medconnect.auth.enums.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.ZonedDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {
    Optional<User> findByEmail(String email);
    Optional<User> findByProviderAndProviderId(AuthProvider provider, String providerId);
    Optional<User> findByVerificationToken(String verificationToken);
    Optional<User> findByResetToken(String resetToken);

    boolean existsByEmail(String email);

    List<User> findByRole(Role role);
    List<User> findByStatus(AccountStatus status);

    // Unlocks all the accounts whose lock period has expired.
    @Modifying
    @Query("""
        UPDATE User u
        SET u.lockedUntil = NULL,
            u.failedLoginAttempts = 0
        WHERE u.lockedUntil IS NOT NULL
        AND u.lockedUntil < :now
""")
    int unlockExpiredAccounts(@Param("now")ZonedDateTime now);

    // Find users whose verification token has expired
    // Used by cleanup job to remove stale unverified accounts
    @Query("""
        SELECT u FROM User u
        WHERE u.emailVerified = false
        AND u.verificationTokenExpiry < :now
        AND u.deletedAt IS NULL
        """)
    List<User> findUnverifiedExpiredAccounts(@Param("now") ZonedDateTime now);

    // Soft delete — sets deletedAt instead of removing the row
    // @Modifying means this query changes data (UPDATE/DELETE)
    @Modifying
    @Query("""
        UPDATE User u
        SET u.deletedAt = :now,
            u.status = com.medconnect.auth.enums.AccountStatus.INACTIVE
        WHERE u.id = :id
        """)
    int softDeleteById(@Param("id") UUID id, @Param("now") ZonedDateTime now);

    // Count users by role — for admin analytics dashboard
    @Query("SELECT COUNT(u) FROM User u WHERE u.role = :role AND u.deletedAt IS NULL")
    long countByRole(@Param("role") Role role);
}
