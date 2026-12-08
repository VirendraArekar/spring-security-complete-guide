# Spring Security Complete Guide (`spring-security-complete-guide`)

An enterprise-grade **Spring Boot 3.4 + Spring Security 6.4** (Java 21) reference application demonstrating modern, production-style security patterns from first principles to hardened container deployment.

---

## Tech Stack

- **Java 21 (LTS)** & **Spring Boot 3.4.1**
- **Spring Security 6.4.2** (Lambda DSL, `SecurityFilterChain`, `AuthorizationFilter`, `SecurityContextHolderFilter`)
- **Spring Data JPA / Hibernate 6.6.4** + **PostgreSQL 16**
- **JWT (`io.jsonwebtoken:jjwt-*` 0.12.6)** + SHA-256 hashed refresh token rotation
- **OAuth2 Client & Resource Server** (Google, GitHub, Keycloak)
- **Redis 7** (Docker Compose) & **Spring Boot Actuator**
- **JUnit 5**, **Mockito**, **Spring Security Test** (`MockMvc`), **Postman**

---

## Key Security Features

- **Multi-Chain Security Architecture** (`SecurityConfig`, `OAuth2ResourceServerConfig`):
  - `@Order(0)` (`/api/v1/oauth2/**`, `keycloak` profile): OAuth2 Resource Server JWT validation + Keycloak `realm_access.roles` mapping.
  - `@Order(1)` (`/api/**`): Stateless REST API (`SessionCreationPolicy.STATELESS`) with JWT Bearer + HTTP Basic, `RequestCorrelationFilter` (`X-Request-Id` / MDC), `RateLimitFilter` (`429`), and security headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy`).
  - `@Order(2)` (`/**`): Stateful web/OAuth2 chain (`formLogin`, `oauth2Login`, `CookieCsrfTokenRepository`, `changeSessionId()` session fixation protection, `maximumSessions(1)`).
- **Database-Backed Identity & Passwords**:
  - `User` & `Role` JPA entities (`users`, `roles`, `user_roles`) with `@EntityGraph` lookups.
  - `CustomUserDetails` (immutable, `Serializable`, `CredentialsContainer`) and `CustomUserDetailsService`.
  - `BCryptPasswordEncoder(12)` isolated in `PasswordEncoderConfig`.
- **JWT & Refresh Token Lifecycle**:
  - Short-lived HS256 JWT access tokens (`jti`, `iss`, `aud`, `sub`, `roles`, `exp` — no PII).
  - Opaque refresh tokens stored as **SHA-256 hashes** (`refresh_tokens`) with rotation and **family-wide reuse detection**.
  - Logout revokes both the refresh token and the active access token `jti`.
- **Fine-Grained Authorization & IDOR Prevention**:
  - URL-level RBAC (`permitAll`, `denyAll`, `hasRole`, `hasAnyAuthority`) + `@EnableMethodSecurity` (`@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed`).
  - `CustomPermissionEvaluator` enforcing document ownership (`ownerId`) with `ROLE_ADMIN` override.
- **Brute-Force & Error Handling**:
  - `AuthenticationEventListener` locks accounts after 5 failed attempts and emits `SECURITY_AUDIT` logs.
  - Unified `ApiErrorResponse` JSON envelope across `CustomAuthenticationEntryPoint` (`401`), `CustomAccessDeniedHandler` (`403`), and `GlobalExceptionHandler`.

---

## Project Structure

```text
src/main/java/com/example/security/
├── config/            # SecurityConfig, MethodSecurityConfig, CorsConfig, AsyncConfig, OAuth2ResourceServerConfig, RoleInitializer
├── controller/        # AuthController, UserController, DocumentController, AdminController, HealthController, OAuth2Controller
├── dto/               # Immutable Java record DTOs with Bean Validation
├── entity/            # User, Role, RefreshToken, Document
├── exception/         # GlobalExceptionHandler (@RestControllerAdvice)
├── repository/        # Spring Data JPA repositories
├── security/
│   ├── filter/        # JwtAuthenticationFilter, RateLimitFilter, RequestCorrelationFilter
│   ├── handler/       # CustomAuthenticationEntryPoint, CustomAccessDeniedHandler, CustomPermissionEvaluator, AuthenticationEventListener
│   ├── jwt/           # JwtProperties, JwtService
│   ├── provider/      # ApiKeyAuthenticationProvider, ApiKeyAuthenticationToken
│   └── user/          # CustomUserDetails, CustomUserDetailsService
├── service/           # AuthService, RefreshTokenService, TokenRevocationService, UserService, DocumentService
└── util/              # SecurityUtils, LogSanitizer
```

---

## Quick Start

### 1. Environment Variables
Create a `.env` file in the project root (excluded from Git via `.gitignore`):

```dotenv
SPRING_PROFILES_ACTIVE=default
DB_DB=security_db
DB_USERNAME=security_user
DB_PASSWORD=security_pass
JWT_SECRET=<base64-encoded-256-bit-secret>
CORS_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
```

Generate a 256-bit Base64 secret:
```bash
openssl rand -base64 32
```

### 2. Run with Docker Compose (App + PostgreSQL + Redis)
```bash
docker compose up -d --build
```

### 3. Or Run Locally with Maven
```bash
docker compose up -d postgres redis
mvn spring-boot:run
```

Base URL: **`http://localhost:8080`**

---

## API Endpoints

| Method | Endpoint | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Application health & `X-Request-Id` check |
| `POST` | `/api/v1/auth/register` | Public | Register user (`ROLE_USER`) |
| `POST` | `/api/v1/auth/login` | Public | Authenticate and issue JWT + refresh token |
| `POST` | `/api/v1/auth/refresh` | Public | Rotate refresh token and issue new JWT |
| `POST` | `/api/v1/auth/logout` | Public/Bearer | Revoke access token `jti` and refresh token |
| `GET` | `/api/v1/users/me` | Authenticated | Current user profile |
| `POST` | `/api/v1/users/change-password` | Authenticated | Rotate password and revoke active refresh tokens |
| `POST` | `/api/v1/documents` | Authenticated | Create document owned by current user |
| `GET` | `/api/v1/documents` | Authenticated | List current user's documents |
| `GET` | `/api/v1/documents/{id}` | Owner / Admin | Get document (`@PostAuthorize` ownership check) |
| `DELETE` | `/api/v1/documents/{id}` | Owner / Admin | Delete document (`CustomPermissionEvaluator`) |
| `GET` | `/api/v1/manager/reports` | `MANAGER` / `ADMIN` | Manager & Admin reports |
| `GET` | `/api/v1/admin/dashboard` | `ADMIN` | Admin dashboard |
| `GET` | `/actuator/health` | Public | Actuator health probe |

### Postman Collection
Import both files from `postman/` into Postman:
- `postman/spring-security-complete-guide.postman_collection.json`
- `postman/spring-security-local.postman_environment.json`

---

## Running Tests

```bash
mvn test
```
Runs 27 unit and `MockMvc` security regression tests (`SecurityWebMvcTest`, `JwtServiceTest`, `AuthServiceTest`, `CustomPermissionEvaluatorTest`, `CustomUserDetailsServiceTest`, `LogSanitizerTest`).
