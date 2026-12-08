package com.example.security.dto;

import java.util.Set;

/**
 * Response payload returned after registration, login, or token refresh.
 */
public record AuthResponse(
        Long id,
        String username,
        String email,
        Set<String> roles,
        String accessToken,
        String refreshToken,
        String tokenType,
        Long expiresIn,
        String message
) {
}
