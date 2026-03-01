package com.medconnect.auth.dto.response;

import com.medconnect.auth.enums.Role;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuthResponse {

    // Tokens
    private String accessToken;
    private String refreshToken;
    private String tokenType = "Bearer";
    private long expiresIn;             // Access token expiry in seconds

    // User info — client needs this to show user's name/role
    private UserInfo user;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class UserInfo {
        private String id;
        private String email;
        private String firstName;
        private String lastName;
        private Role role;
        private boolean emailVerified;
        private boolean twoFactorEnabled;
    }
}
