package com.medconnect.auth.security;

import com.medconnect.auth.entity.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

// ──────────────────────────────────────────
// UserPrincipal is the bridge between OUR
// User entity and Spring Security's world.
//
// Real life analogy: Think of it as an
// "employee ID card" — it wraps the full
// employee file (User) but only exposes
// what the security system needs to know.
// ──────────────────────────────────────────

public class UserPrincipal implements UserDetails {

    private final User user;

    public UserPrincipal(User user) {
        this.user = user;
    }

    // Give Spring Security access to the underlying User
    public User getUser() {
        return user;
    }

    // ──────────────────────────────────────────
    // What roles/permissions does this user have?
    // Spring Security uses this for @PreAuthorize
    // and .hasRole() checks
    // ──────────────────────────────────────────

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return List.of(
                new SimpleGrantedAuthority("ROLE_" + user.getRole().name())
        );
    }

    @Override
    public String getPassword() {
        return user.getPasswordHash();
    }

    @Override
    public String getUsername() {
        return user.getEmail();         // Email is our username
    }

    // ──────────────────────────────────────────
    // Account state checks
    // Spring Security calls these automatically
    // ──────────────────────────────────────────

    @Override
    public boolean isAccountNonExpired() {
        return true;                    // We don't expire accounts
    }

    @Override
    public boolean isAccountNonLocked() {
        return !user.isLocked();        // Uses our helper method!
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;                    // We don't expire credentials
    }

    @Override
    public boolean isEnabled() {
        return user.isActive();         // Uses our helper method!
    }
}