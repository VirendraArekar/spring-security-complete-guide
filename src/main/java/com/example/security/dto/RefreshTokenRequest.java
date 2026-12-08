package com.example.security.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload for rotating an opaque refresh token.
 */
public record RefreshTokenRequest(
        @NotBlank(message = "Refresh token is required")
        String refreshToken
) {
}
