package com.example.security.security.handler;

import com.example.security.entity.Document;
import com.example.security.repository.DocumentRepository;
import com.example.security.security.user.CustomUserDetails;
import java.io.Serializable;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Custom {@link PermissionEvaluator} supporting hasPermission(...) expressions in @PreAuthorize.
 * Enforces resource ownership while granting full access to ROLE_ADMIN.
 */
@Component
public class CustomPermissionEvaluator implements PermissionEvaluator {

    private final DocumentRepository documentRepository;

    public CustomPermissionEvaluator(DocumentRepository documentRepository) {
        this.documentRepository = documentRepository;
    }

    @Override
    public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        if (authentication == null || !authentication.isAuthenticated() || targetDomainObject == null) {
            return false;
        }
        if (hasAdminRole(authentication)) {
            return true;
        }
        if (targetDomainObject instanceof Document document && authentication.getPrincipal() instanceof CustomUserDetails user) {
            return document.getOwnerId().equals(user.getId());
        }
        return false;
    }

    @Override
    public boolean hasPermission(
            Authentication authentication,
            Serializable targetId,
            String targetType,
            Object permission
    ) {
        if (authentication == null || !authentication.isAuthenticated() || targetId == null || targetType == null) {
            return false;
        }
        if (hasAdminRole(authentication)) {
            return true;
        }
        if ("Document".equalsIgnoreCase(targetType)
                && targetId instanceof Long documentId
                && authentication.getPrincipal() instanceof CustomUserDetails user) {
            return documentRepository.findById(documentId)
                    .map(doc -> doc.getOwnerId().equals(user.getId()))
                    .orElse(false);
        }
        return false;
    }

    private boolean hasAdminRole(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .anyMatch(auth -> "ROLE_ADMIN".equals(auth.getAuthority()));
    }
}
