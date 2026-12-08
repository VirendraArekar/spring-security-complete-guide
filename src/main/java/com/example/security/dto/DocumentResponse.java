package com.example.security.dto;

import com.example.security.entity.Document;
import java.time.Instant;

/**
 * Safe response projection for {@link Document}.
 */
public record DocumentResponse(
        Long id,
        String title,
        String content,
        Long ownerId,
        Instant createdAt
) {
    public static DocumentResponse from(Document document) {
        return new DocumentResponse(
                document.getId(),
                document.getTitle(),
                document.getContent(),
                document.getOwnerId(),
                document.getCreatedAt()
        );
    }
}
