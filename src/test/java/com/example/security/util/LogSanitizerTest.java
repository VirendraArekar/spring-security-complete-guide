package com.example.security.util;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class LogSanitizerTest {

    @Test
    void sanitizeForLog_stripsNewlinesAndCarriageReturns() {
        String malicious = "alice\nINFO Fake log entry\r\n";
        assertThat(LogSanitizer.sanitizeForLog(malicious))
                .doesNotContain("\n", "\r")
                .isEqualTo("alice_INFO Fake log entry__");
    }

    @Test
    void maskSecret_hidesTokenBody() {
        assertThat(LogSanitizer.maskSecret("eyJhbGciOiJIUzI1NiJ9.secret")).isEqualTo("eyJh****");
        assertThat(LogSanitizer.maskSecret("abc")).isEqualTo("****");
    }

    @Test
    void toSafeStorageFilename_rejectsTraversalAndDisallowedExtensions() {
        assertThatThrownBy(() -> LogSanitizer.toSafeStorageFilename("../../etc/passwd.pdf"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LogSanitizer.toSafeStorageFilename("payload.exe"))
                .isInstanceOf(IllegalArgumentException.class);

        String safe = LogSanitizer.toSafeStorageFilename("report.PDF");
        assertThat(safe).endsWith(".pdf").doesNotContain("report");
    }
}
