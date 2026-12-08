package com.example.security;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.security.config.CorsConfig;
import com.example.security.config.MethodSecurityConfig;
import com.example.security.config.PasswordEncoderConfig;
import com.example.security.config.SecurityConfig;
import com.example.security.controller.AdminController;
import com.example.security.controller.HealthController;
import com.example.security.controller.UserController;
import com.example.security.entity.Role;
import com.example.security.entity.User;
import com.example.security.repository.DocumentRepository;
import com.example.security.repository.RefreshTokenRepository;
import com.example.security.repository.RoleRepository;
import com.example.security.repository.UserRepository;
import com.example.security.security.handler.CustomAccessDeniedHandler;
import com.example.security.security.handler.CustomAuthenticationEntryPoint;
import com.example.security.security.handler.CustomPermissionEvaluator;
import com.example.security.security.jwt.JwtProperties;
import com.example.security.security.jwt.JwtService;
import com.example.security.security.user.CustomUserDetails;
import com.example.security.security.user.CustomUserDetailsService;
import com.example.security.service.TokenRevocationService;
import com.example.security.service.UserService;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = {HealthController.class, AdminController.class, UserController.class})
@Import({
        SecurityConfig.class,
        MethodSecurityConfig.class,
        CorsConfig.class,
        PasswordEncoderConfig.class,
        CustomAuthenticationEntryPoint.class,
        CustomAccessDeniedHandler.class,
        CustomPermissionEvaluator.class,
        CustomUserDetailsService.class,
        JwtService.class,
        TokenRevocationService.class,
        UserService.class
})
@EnableConfigurationProperties(JwtProperties.class)
class SecurityWebMvcTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private RoleRepository roleRepository;

    @MockitoBean
    private RefreshTokenRepository refreshTokenRepository;

    @MockitoBean
    private DocumentRepository documentRepository;

    @Test
    void healthEndpoint_isPublicAndIncludesSecurityAndCorrelationHeaders() throws Exception {
        mockMvc.perform(get("/api/v1/health").header("X-Request-Id", "test-trace-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(header().string("X-Request-Id", "test-trace-1"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().exists("Content-Security-Policy"));
    }

    @Test
    void protectedEndpoint_whenUnauthenticated_returns401Json() throws Exception {
        mockMvc.perform(get("/api/v1/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.path").value("/api/v1/users/me"));
    }

    @Test
    @WithMockUser(username = "alice", roles = "USER")
    void adminEndpoint_whenUserRole_returns403Json() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.error").value("Forbidden"));
    }

    @Test
    @WithMockUser(username = "admin", roles = "ADMIN")
    void adminEndpoint_whenAdminRole_returns200() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Welcome to the Admin Dashboard"));
    }

    @Test
    @WithMockUser(username = "mgr", roles = "MANAGER")
    void managerEndpoint_whenManagerRole_returns200() throws Exception {
        mockMvc.perform(get("/api/v1/manager/reports"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Manager & Admin Reports"));
    }

    @Test
    @WithMockUser(username = "admin", roles = "ADMIN")
    void internalEndpoint_denyAll_returns403EvenForAdmin() throws Exception {
        mockMvc.perform(get("/api/v1/internal/secret"))
                .andExpect(status().isForbidden());
    }

    @Test
    void jwtAuthentication_whenValidBearerToken_authenticatesUser() throws Exception {
        User alice = new User("alice", "alice@example.com", "hashed");
        ReflectionTestUtils.setField(alice, "id", 42L);
        alice.addRole(new Role("ROLE_USER", "Standard user"));
        when(userRepository.findByUsernameOrEmail("alice", "alice")).thenReturn(Optional.of(alice));

        String token = jwtService.generateAccessToken(new CustomUserDetails(alice));

        mockMvc.perform(get("/api/v1/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(42))
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));
    }

    @Test
    void jwtAuthentication_whenInvalidBearerToken_returns401WithJwtErrorMessage() throws Exception {
        mockMvc.perform(get("/api/v1/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer invalid.jwt.token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Invalid JWT token"));
    }

    @Test
    void corsPreflight_whenAllowedOrigin_returns200() throws Exception {
        mockMvc.perform(options("/api/v1/users/me")
                        .header(HttpHeaders.ORIGIN, "http://localhost:3000")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "http://localhost:3000"));
    }

    @Test
    void corsPreflight_whenDisallowedOrigin_returns403() throws Exception {
        mockMvc.perform(options("/api/v1/users/me")
                        .header(HttpHeaders.ORIGIN, "https://evil.example.com")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(username = "alice", roles = "USER")
    void webLogout_requiresCsrfToken() throws Exception {
        mockMvc.perform(post("/logout"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/logout").with(csrf()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/login?logout"));
    }
}
