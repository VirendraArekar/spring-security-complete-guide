package com.example.security.security.provider;

import java.util.Collection;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * Custom {@link org.springframework.security.core.Authentication} token for service-to-service API keys.
 */
public class ApiKeyAuthenticationToken extends AbstractAuthenticationToken {

    private final String apiKey;
    private final String principalName;

    private ApiKeyAuthenticationToken(String apiKey) {
        super(null);
        this.apiKey = apiKey;
        this.principalName = null;
        setAuthenticated(false);
    }

    private ApiKeyAuthenticationToken(String principalName, Collection<? extends GrantedAuthority> authorities) {
        super(authorities);
        this.apiKey = null;
        this.principalName = principalName;
        super.setAuthenticated(true);
    }

    public static ApiKeyAuthenticationToken unauthenticated(String apiKey) {
        return new ApiKeyAuthenticationToken(apiKey);
    }

    public static ApiKeyAuthenticationToken authenticated(
            String principalName,
            Collection<? extends GrantedAuthority> authorities
    ) {
        return new ApiKeyAuthenticationToken(principalName, authorities);
    }

    @Override
    public Object getCredentials() {
        return apiKey;
    }

    @Override
    public Object getPrincipal() {
        return principalName;
    }
}
