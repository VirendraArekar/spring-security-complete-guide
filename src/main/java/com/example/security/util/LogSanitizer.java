package com.example.security.util;

import java.util.Set;
import java.util.UUID;

/**
 * Security utilities for log-injection sanitization, secret masking,
 * and safe file upload validation.
 */
public final class LogSanitizer {

    private static final Set<String> ALLOWED_UPLOAD_EXTENSIONS = Set.of("pdf", "png", "jpg", "jpeg");

    private LogSanitizer() {
    }

    /**
     * Strips CR/LF/tab characters to prevent log forging (CWE-117).
     */
    public static String sanitizeForLog(String input) {
        if (input == null) {
            return "null";
        }
        return input.replace('\r', '_').replace('\n', '_').replace('\t', '_');
    }

    /**
     * Masks sensitive tokens/secrets so only the first 4 characters are visible in logs.
     */
    public static String maskSecret(String secret) {
        if (secret == null || secret.length() <= 4) {
            return "****";
        }
        return secret.substring(0, 4) + "****";
    }

    /**
     * Validates an uploaded filename against path traversal and allowlisted extensions,
     * returning a randomized storage filename.
     */
    public static String toSafeStorageFilename(String originalFilename) {
        if (originalFilename == null || originalFilename.isBlank()) {
            throw new IllegalArgumentException("Filename must not be blank");
        }
        if (originalFilename.contains("..") || originalFilename.contains("/") || originalFilename.contains("\\")) {
            throw new IllegalArgumentException("Invalid filename path characters");
        }
        int dotIndex = originalFilename.lastIndexOf('.');
        if (dotIndex < 1 || dotIndex == originalFilename.length() - 1) {
            throw new IllegalArgumentException("File must have a valid extension");
        }
        String ext = originalFilename.substring(dotIndex + 1).toLowerCase();
        if (!ALLOWED_UPLOAD_EXTENSIONS.contains(ext)) {
            throw new IllegalArgumentException("Unsupported file extension: " + ext);
        }
        return UUID.randomUUID() + "." + ext;
    }
}
