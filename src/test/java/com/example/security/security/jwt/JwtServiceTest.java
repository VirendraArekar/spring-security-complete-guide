package com.example.security.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.security.entity.Role;
import com.example.security.entity.User;
import com.example.security.security.user.CustomUserDetails;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.security.SignatureException;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class JwtServiceTest {

    private static final String TEST_SECRET =
            "dGVzdC1zZWNyZXQta2V5LWZvci1qd3QtdW5pdC10ZXN0cy0yNTYtYml0cw==";

    @Test
    void generateAndValidateToken_succeedsAndExtractsClaims() {
        JwtProperties props = new JwtProperties(
                TEST_SECRET, "test-issuer", "test-audience",
                Duration.ofMinutes(15), Duration.ofDays(7)
        );
        JwtService jwtService = new JwtService(props);

        User user = new User("alice", "alice@example.com", "hashed");
        user.addRole(new Role("ROLE_USER", "Standard user"));
        CustomUserDetails details = new CustomUserDetails(user);

        String token = jwtService.generateAccessToken(details);
        Claims claims = jwtService.parseAndValidateClaims(token);

        assertThat(jwtService.extractUsername(claims)).isEqualTo("alice");
        assertThat(jwtService.extractTokenId(claims)).isNotBlank();
        assertThat(jwtService.extractAuthorities(claims))
                .extracting("authority")
                .containsExactly("ROLE_USER");
        assertThat(claims.get("email")).isNull(); // No PII in JWT payload
    }

    @Test
    void parseAndValidateClaims_whenTampered_throwsSignatureException() {
        JwtProperties props = new JwtProperties(
                TEST_SECRET, "test-issuer", "test-audience",
                Duration.ofMinutes(15), Duration.ofDays(7)
        );
        JwtService jwtService = new JwtService(props);
        User user = new User("alice", "alice@example.com", "hashed");
        String token = jwtService.generateAccessToken(new CustomUserDetails(user));

        String tampered = token.substring(0, token.length() - 4) + "xxxx";

        assertThatThrownBy(() -> jwtService.parseAndValidateClaims(tampered))
                .isInstanceOf(SignatureException.class);
    }

    @Test
    void parseAndValidateClaims_whenExpired_throwsExpiredJwtException() {
        JwtProperties props = new JwtProperties(
                TEST_SECRET, "test-issuer", "test-audience",
                Duration.ofSeconds(-5), Duration.ofDays(7)
        );
        JwtService jwtService = new JwtService(props);
        User user = new User("alice", "alice@example.com", "hashed");
        String expiredToken = jwtService.generateAccessToken(new CustomUserDetails(user));

        assertThatThrownBy(() -> jwtService.parseAndValidateClaims(expiredToken))
                .isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    void parseAndValidateClaims_whenIssuerMismatch_throwsIncorrectClaimException() {
        JwtProperties issuerA = new JwtProperties(
                TEST_SECRET, "issuer-a", "test-audience",
                Duration.ofMinutes(15), Duration.ofDays(7)
        );
        JwtProperties issuerB = new JwtProperties(
                TEST_SECRET, "issuer-b", "test-audience",
                Duration.ofMinutes(15), Duration.ofDays(7)
        );
        String tokenFromA = new JwtService(issuerA)
                .generateAccessToken(new CustomUserDetails(new User("alice", "alice@example.com", "hashed")));

        assertThatThrownBy(() -> new JwtService(issuerB).parseAndValidateClaims(tokenFromA))
                .isInstanceOf(IncorrectClaimException.class);
    }
}
