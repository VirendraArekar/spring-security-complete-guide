package com.example.security.security.handler;

import com.example.security.repository.UserRepository;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Listens to Spring Security authentication events for security audit logging
 * and brute-force account lockout protection.
 */
@Component
public class AuthenticationEventListener {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final Logger auditLog = LoggerFactory.getLogger("SECURITY_AUDIT");

    private final UserRepository userRepository;

    public AuthenticationEventListener(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @EventListener
    @Transactional
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        String username = event.getAuthentication().getName();
        userRepository.findByUsernameOrEmail(username, username).ifPresent(user -> {
            if (user.getFailedLoginAttempts() > 0 || !user.isAccountNonLocked()) {
                user.setFailedLoginAttempts(0);
                user.setAccountNonLocked(true);
                user.setLockTime(null);
                userRepository.save(user);
            }
        });
        auditLog.info("AUTH_SUCCESS principal={}", username);
    }

    @EventListener
    @Transactional
    public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
        String username = String.valueOf(event.getAuthentication().getPrincipal());
        userRepository.findByUsernameOrEmail(username, username).ifPresent(user -> {
            int attempts = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(attempts);
            if (attempts >= MAX_FAILED_ATTEMPTS) {
                user.setAccountNonLocked(false);
                user.setLockTime(Instant.now());
                auditLog.warn("ACCOUNT_LOCKED principal={} attempts={}", username, attempts);
            } else {
                auditLog.warn("AUTH_FAILURE principal={} attempts={}", username, attempts);
            }
            userRepository.save(user);
        });
    }
}
