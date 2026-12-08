package com.example.security.repository;

import com.example.security.entity.Document;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Spring Data JPA repository for {@link Document}.
 */
public interface DocumentRepository extends JpaRepository<Document, Long> {

    List<Document> findAllByOwnerId(Long ownerId);
}
