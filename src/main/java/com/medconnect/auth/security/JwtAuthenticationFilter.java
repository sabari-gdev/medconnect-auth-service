package com.medconnect.auth.security;

import com.medconnect.auth.entity.User;
import com.medconnect.auth.enums.AccountStatus;
import com.medconnect.auth.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String AUTH_HEADER = "Authorization";

    private final com.medconnect.auth.security.JwtService jwtService;
    private final UserRepository userRepository;

    public JwtAuthenticationFilter(com.medconnect.auth.security.JwtService jwtService, UserRepository userRepository) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    // ──────────────────────────────────────────
    // This method runs on EVERY incoming request
    // Think of it as the security guard at the door
    // ──────────────────────────────────────────

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        // Step 1 — Extract the Authorization header
        // Every authenticated request must have:
        // Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
        final String authHeader = request.getHeader(AUTH_HEADER);

        // Step 2 — If no token, skip authentication
        // Spring Security will handle it as anonymous request
        if (authHeader == null || !authHeader.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        // Step 3 — Extract the raw token (remove "Bearer " prefix)
        final String jwt = authHeader.substring(BEARER_PREFIX.length());

        try {
            // Step 4 — Validate the token
            if (!jwtService.isTokenValid(jwt)) {
                log.warn("Invalid JWT token for request: {}", request.getRequestURI());
                filterChain.doFilter(request, response);
                return;
            }

            // Step 5 — Ensure it's an ACCESS token, not a refresh token
            // Refresh tokens should only be used at /auth/refresh endpoint
            if (!jwtService.isAccessToken(jwt)) {
                log.warn("Refresh token used as access token for: {}", request.getRequestURI());
                filterChain.doFilter(request, response);
                return;
            }

            // Step 6 — Extract user ID from token
            final String userId = jwtService.extractUserId(jwt);

            // Step 7 — Only authenticate if not already authenticated
            // Prevents double authentication in the same request
            if (userId != null &&
                    SecurityContextHolder.getContext().getAuthentication() == null) {

                // Step 8 — Load user from database
                // We verify the user still exists and is active
                Optional<User> userOptional = userRepository
                        .findById(UUID.fromString(userId));

                if (userOptional.isPresent()) {
                    User user = userOptional.get();

                    // Step 9 — Check user account is still active
                    if (!user.isLocked() &&
                            (user.isActive() ||
                                    user.getStatus() == AccountStatus.PENDING_VERIFICATION)) {

                        // Step 10 — Build Spring Security authentication object
                        // ROLE_ prefix is required by Spring Security convention
                        UsernamePasswordAuthenticationToken authentication = getAuthentication(user);

                        // Add request details (IP, session) to authentication
                        authentication.setDetails(
                                new WebAuthenticationDetailsSource().buildDetails(request)
                        );

                        // Step 11 — Store authentication in Security Context
                        // This is how Spring Security knows the user is authenticated
                        // for the rest of this request's lifecycle
                        SecurityContextHolder.getContext()
                                .setAuthentication(authentication);

                        log.debug("Authenticated user: {} with role: {}",
                                user.getEmail(), user.getRole());
                    }
                }
            }

        } catch (Exception e) {
            log.error("Authentication error for request {}: {}",
                    request.getRequestURI(), e.getMessage());
        }

        // Step 12 — Always continue the filter chain
        // Even if authentication failed, let Spring Security
        // handle the 401/403 response appropriately
        filterChain.doFilter(request, response);
    }

    private static @org.jspecify.annotations.NonNull UsernamePasswordAuthenticationToken getAuthentication(User user) {
        List<SimpleGrantedAuthority> authorities = List.of(
                new SimpleGrantedAuthority("ROLE_" + user.getRole().name())
        );

        return new UsernamePasswordAuthenticationToken(
                user,           // principal — who is authenticated
                null,           // credentials — null after authentication
                authorities     // what roles/permissions they have
        );
    }

    // ──────────────────────────────────────────
    // Skip JWT filter for public endpoints
    // No point running this filter for /auth/login
    // since the user doesn't have a token yet!
    // ──────────────────────────────────────────


}