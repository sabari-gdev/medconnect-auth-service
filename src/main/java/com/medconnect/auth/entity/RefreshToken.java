package com.medconnect.auth.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.ZonedDateTime;
import java.util.UUID;

@Entity
@Table(name = "refresh_tokens")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    // ──────────────────────────────────────────
    // Relationship — Many tokens belong to one user
    // ──────────────────────────────────────────

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    // ──────────────────────────────────────────
    // Token Data
    // ──────────────────────────────────────────

    @Column(name = "token", nullable = false, unique = true, length = 512)
    private String token;

    @Column(name = "device_info", length = 255)
    private String deviceInfo;

    @Column(name = "ip_address", length = 45)
    private String ipAddress;

    @Column(name = "expires_at", nullable = false)
    private ZonedDateTime expiresAt;

    @Column(name = "revoked", nullable = false)
    @Builder.Default
    private Boolean revoked = false;

    @Column(name = "revoked_at")
    private ZonedDateTime revokedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private ZonedDateTime createdAt;

    // ──────────────────────────────────────────
    // Lifecycle
    // ──────────────────────────────────────────

    @PrePersist
    protected void onCreate() {
        createdAt = ZonedDateTime.now();
    }

    // ──────────────────────────────────────────
    // Helper Methods
    // ──────────────────────────────────────────

    public boolean isExpired() {
        return ZonedDateTime.now().isAfter(expiresAt);
    }

    public boolean isValid() {
        return !Boolean.TRUE.equals(revoked) && !isExpired();
    }

    public void revoke() {
        this.revoked = true;
        this.revokedAt = ZonedDateTime.now();
    }
}