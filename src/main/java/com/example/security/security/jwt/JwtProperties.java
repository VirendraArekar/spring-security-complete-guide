package com.example.security.security.jwt;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Externalized JWT configuration properties bound from {@code app.security.jwt.*}.
 */
@Validated
@ConfigurationProperties(prefix = "app.security.jwt")
public record JwtProperties(
        @NotBlank(message = "JWT secret must be configured via JWT_SECRET")
        String secret,

        @NotBlank(message = "JWT issuer must be configured")
        String issuer,

        @NotBlank(message = "JWT audience must be configured")
        String audience,

        @NotNull(message = "Access token expiration must be configured")
        Duration accessTokenExpiration,

        @NotNull(message = "Refresh token expiration must be configured")
        Duration refreshTokenExpiration
) {
}
