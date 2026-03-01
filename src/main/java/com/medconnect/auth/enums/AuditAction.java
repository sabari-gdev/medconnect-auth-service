package com.medconnect.auth.enums;

public enum AuditAction {
    // Auth actions
    REGISTER,
    LOGIN,
    LOGOUT,
    LOGIN_FAILED,
    ACCOUNT_LOCKED,

    // Token actions
    TOKEN_REFRESH,
    TOKEN_REVOKED,

    // Password actions
    PASSWORD_RESET_REQUESTED,
    PASSWORD_RESET_COMPLETED,
    PASSWORD_CHANGED,

    // Email actions
    EMAIL_VERIFICATION_SENT,
    EMAIL_VERIFIED,

    // 2FA actions
    TWO_FACTOR_ENABLED,
    TWO_FACTOR_DISABLED,
    TWO_FACTOR_VERIFIED,
    TWO_FACTOR_FAILED,

    // OAuth actions
    OAUTH_LOGIN,
    OAUTH_LINKED,

    // Account actions
    ACCOUNT_UPDATED,
    ACCOUNT_DEACTIVATED,
    ACCOUNT_DELETED
}