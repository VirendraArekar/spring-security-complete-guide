package com.example.security.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import java.util.Map;

/**
 * Consistent JSON error envelope for both Spring Security filter errors (401/403)
 * and Spring MVC @RestControllerAdvice exceptions (400/404/409/500).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiErrorResponse(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path,
        String requestId,
        Map<String, String> validationErrors
) {
    public ApiErrorResponse(int status, String error, String message, String path, String requestId) {
        this(Instant.now(), status, error, message, path, requestId, null);
    }
}
