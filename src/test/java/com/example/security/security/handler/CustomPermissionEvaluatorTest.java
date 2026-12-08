package com.example.security.security.handler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.example.security.entity.Document;
import com.example.security.entity.Role;
import com.example.security.entity.User;
import com.example.security.repository.DocumentRepository;
import com.example.security.security.user.CustomUserDetails;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class CustomPermissionEvaluatorTest {

    @Mock
    private DocumentRepository documentRepository;

    @InjectMocks
    private CustomPermissionEvaluator evaluator;

    @Test
    void hasPermission_whenUserOwnsDocument_returnsTrue() {
        Authentication auth = authFor(10L, "alice", "ROLE_USER");
        Document doc = new Document("Spec", "Body", 10L);
        when(documentRepository.findById(100L)).thenReturn(Optional.of(doc));

        assertThat(evaluator.hasPermission(auth, 100L, "Document", "DELETE")).isTrue();
    }

    @Test
    void hasPermission_whenUserDoesNotOwnDocument_returnsFalse() {
        Authentication auth = authFor(10L, "alice", "ROLE_USER");
        Document doc = new Document("Spec", "Body", 99L);
        when(documentRepository.findById(100L)).thenReturn(Optional.of(doc));

        assertThat(evaluator.hasPermission(auth, 100L, "Document", "DELETE")).isFalse();
    }

    @Test
    void hasPermission_whenUserIsAdmin_returnsTrueEvenIfNotOwner() {
        Authentication auth = authFor(1L, "admin", "ROLE_ADMIN");

        assertThat(evaluator.hasPermission(auth, 100L, "Document", "DELETE")).isTrue();
    }

    private Authentication authFor(Long id, String username, String roleName) {
        User user = new User(username, username + "@example.com", "hashed");
        ReflectionTestUtils.setField(user, "id", id);
        user.addRole(new Role(roleName, roleName));
        CustomUserDetails details = new CustomUserDetails(user);
        return UsernamePasswordAuthenticationToken.authenticated(details, null, details.getAuthorities());
    }
}
