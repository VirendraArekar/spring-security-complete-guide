package com.example.security.config;

import com.example.security.entity.Role;
import com.example.security.repository.RoleRepository;
import java.util.List;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Seeds baseline RBAC roles idempotently on application startup.
 */
@Component
public class RoleInitializer implements CommandLineRunner {

    private final RoleRepository roleRepository;

    public RoleInitializer(RoleRepository roleRepository) {
        this.roleRepository = roleRepository;
    }

    @Override
    @Transactional
    public void run(String... args) {
        List<Role> defaultRoles = List.of(
                new Role("ROLE_USER", "Standard authenticated user"),
                new Role("ROLE_MANAGER", "Manager with elevated operational access"),
                new Role("ROLE_ADMIN", "System administrator with full access")
        );

        for (Role role : defaultRoles) {
            if (!roleRepository.existsByName(role.getName())) {
                roleRepository.save(role);
            }
        }
    }
}
