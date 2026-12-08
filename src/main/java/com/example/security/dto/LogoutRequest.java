package com.example.security.dto;

/**
 * Optional request payload for /api/v1/auth/logout containing the refresh token to revoke.
 */
public record LogoutRequest(
        String refreshToken
) {
}
