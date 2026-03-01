package com.medconnect.auth.config;

import com.medconnect.auth.security.JwtAuthenticationFilter;
import com.medconnect.auth.security.UserPrincipal;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import com.medconnect.auth.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;

import java.util.List;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity       // Enables @PreAuthorize on controller methods
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;
    private final UserRepository userRepository;

    @Value("${app.frontend.url}")
    private String frontendUrl;

    public SecurityConfig(
            JwtAuthenticationFilter jwtAuthFilter,
            UserRepository userRepository
    ) {
        this.jwtAuthFilter = jwtAuthFilter;
        this.userRepository = userRepository;
    }

    // ──────────────────────────────────────────
    // 🔐 SECURITY FILTER CHAIN
    // The main security configuration
    // Defines what's public and what's protected
    // ──────────────────────────────────────────

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // Disable CSRF — not needed for REST APIs with JWT
                // CSRF is only needed for browser session-based auth
                .csrf(AbstractHttpConfigurer::disable)

                // Configure CORS — who can call our API
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // Define public vs protected endpoints
                .authorizeHttpRequests(auth -> auth
                        // ✅ Public endpoints — no token required
                        .requestMatchers(
                                "/api/v1/auth/register",
                                "/api/v1/auth/login",
                                "/api/v1/auth/refresh",
                                "/api/v1/auth/verify-email",
                                "/api/v1/auth/forgot-password",
                                "/api/v1/auth/reset-password",
                                "/api/v1/auth/health",
                                "/actuator/health",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs/**"
                        ).permitAll()

                        // 🔒 Admin only endpoints
                        .requestMatchers("/api/v1/admin/**")
                        .hasRole("ADMIN")

                        // 🔒 Doctor only endpoints
                        .requestMatchers("/api/v1/doctor/**")
                        .hasAnyRole("DOCTOR", "ADMIN")

                        // 🔒 Everything else requires authentication
                        .anyRequest().authenticated()
                )

                // Stateless session — no server-side sessions
                // Every request must carry its own JWT
                // This is what makes microservices scalable
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                // Plug in our custom authentication provider
                .authenticationProvider(authenticationProvider())

                // Add our JWT filter BEFORE Spring's default auth filter
                // So JWT authentication happens first
                .addFilterBefore(
                        jwtAuthFilter,
                        UsernamePasswordAuthenticationFilter.class
                );

        return http.build();
    }

    // ──────────────────────────────────────────
    // 🌐 CORS CONFIGURATION
    // Controls which frontend origins can call our API
    // ──────────────────────────────────────────

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();

        // Allow requests from our frontend
        config.setAllowedOrigins(List.of(
                frontendUrl,                        // React: http://localhost:5173
                "http://localhost:4200",            // Angular: http://localhost:4200
                "http://localhost:3000"             // Any other local dev
        ));

        // Allowed HTTP methods
        config.setAllowedMethods(List.of(
                "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
        ));

        // Allowed headers in requests
        config.setAllowedHeaders(List.of(
                "Authorization",
                "Content-Type",
                "X-Requested-With",
                "Accept",
                "X-Device-Info"                     // Custom header for device tracking
        ));

        // Allow cookies and Authorization headers in responses
        config.setAllowCredentials(true);

        // Cache CORS preflight response for 1 hour
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

    // ──────────────────────────────────────────
    // 🔑 PASSWORD ENCODER
    // BCrypt is the industry standard for password hashing
    // Strength 12 = 2^12 hashing rounds — very secure
    // ──────────────────────────────────────────

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    // ──────────────────────────────────────────
    // 👤 USER DETAILS SERVICE
    // Tells Spring Security HOW to load a user
    // Used by DaoAuthenticationProvider below
    // ──────────────────────────────────────────

    @Bean
    public UserDetailsService userDetailsService() {
        return email -> userRepository.findByEmail(email)
                .map(UserPrincipal::new)
                .orElseThrow(() ->
                        new UsernameNotFoundException("User not found: " + email)
                );
    }

    // ──────────────────────────────────────────
    // 🏗️ AUTHENTICATION PROVIDER
    // Wires together UserDetailsService + PasswordEncoder
    // Spring uses this to verify login credentials
    // ──────────────────────────────────────────

    @Bean
    public AuthenticationProvider authenticationProvider() {
        // Spring Security 7.x requires UserDetailsService in constructor
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService());
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    // ──────────────────────────────────────────
    // 🎯 AUTHENTICATION MANAGER
    // The entry point for authenticating credentials
    // Injected into AuthService to trigger login
    // ──────────────────────────────────────────

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration config
    ) throws Exception {
        return config.getAuthenticationManager();
    }
}