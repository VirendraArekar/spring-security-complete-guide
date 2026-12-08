package com.example.security.controller;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoints demonstrating OAuth2/OIDC client login principal and Resource Server JWT claims.
 */
@RestController
public class OAuth2Controller {

    @GetMapping("/oauth2/me")
    public ResponseEntity<Map<String, Object>> oauth2ClientUser(@AuthenticationPrincipal OAuth2User principal) {
        if (principal == null) {
            return ResponseEntity.ok(Map.of("authenticated", false));
        }
        return ResponseEntity.ok(Map.of(
                "name", principal.getName(),
                "attributes", principal.getAttributes()
        ));
    }

    @GetMapping("/api/v1/oauth2/me")
    public ResponseEntity<Map<String, Object>> resourceServerUser(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(Map.of(
                "subject", jwt.getSubject(),
                "issuer", jwt.getIssuer() != null ? jwt.getIssuer().toString() : "",
                "claims", jwt.getClaims()
        ));
    }
}
