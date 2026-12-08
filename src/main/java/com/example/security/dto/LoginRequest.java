package com.example.security.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload for authenticating a user via username or email.
 */
public record LoginRequest(
        @NotBlank(message = "Username or email is required")
        String usernameOrEmail,

        @NotBlank(message = "Password is required")
        String password
) {
}
