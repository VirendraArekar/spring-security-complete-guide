package com.example.security.security.provider;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

/**
 * Custom {@link AuthenticationProvider} demonstrating multi-provider authentication
 * alongside {@code DaoAuthenticationProvider}. Uses constant-time comparison.
 */
@Component
public class ApiKeyAuthenticationProvider implements AuthenticationProvider {

    private final byte[] expectedApiKeyBytes;

    public ApiKeyAuthenticationProvider(
            @Value("${app.security.api-key:dev-internal-service-key}") String expectedApiKey
    ) {
        this.expectedApiKeyBytes = expectedApiKey.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        String presentedKey = (String) authentication.getCredentials();
        if (presentedKey == null || presentedKey.isBlank()) {
            throw new BadCredentialsException("Missing API key");
        }

        byte[] presentedBytes = presentedKey.getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(expectedApiKeyBytes, presentedBytes)) {
            throw new BadCredentialsException("Invalid API key");
        }

        return ApiKeyAuthenticationToken.authenticated(
                "internal-service",
                List.of(new SimpleGrantedAuthority("ROLE_SERVICE"))
        );
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return ApiKeyAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
