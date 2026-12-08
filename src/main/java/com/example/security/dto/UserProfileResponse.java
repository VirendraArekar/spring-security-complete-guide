package com.example.security.dto;

import java.util.Set;

/**
 * Safe user profile projection returned by /api/v1/users/me.
 */
public record UserProfileResponse(
        Long id,
        String username,
        String email,
        Set<String> roles
) {
}
