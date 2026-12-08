package com.example.security.service;

import com.example.security.dto.DocumentRequest;
import com.example.security.dto.DocumentResponse;
import com.example.security.entity.Document;
import com.example.security.repository.DocumentRepository;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Demonstrates method-level security (@PreAuthorize, @PostAuthorize, hasPermission)
 * and ownership-based IDOR protection.
 */
@Service
public class DocumentService {

    private final DocumentRepository documentRepository;

    public DocumentService(DocumentRepository documentRepository) {
        this.documentRepository = documentRepository;
    }

    @Transactional
    @PreAuthorize("hasAnyRole('USER', 'MANAGER', 'ADMIN')")
    public DocumentResponse createDocument(DocumentRequest request, Long ownerId) {
        Document saved = documentRepository.save(
                new Document(request.title().trim(), request.content().trim(), ownerId)
        );
        return DocumentResponse.from(saved);
    }

    @Transactional(readOnly = true)
    @PreAuthorize("isAuthenticated()")
    public List<DocumentResponse> getMyDocuments(Long ownerId) {
        return documentRepository.findAllByOwnerId(ownerId).stream()
                .map(DocumentResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    @PostAuthorize("returnObject.ownerId().equals(authentication.principal.id) or hasRole('ADMIN')")
    public DocumentResponse getDocumentById(Long id) {
        Document document = documentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Document not found"));
        return DocumentResponse.from(document);
    }

    @Transactional
    @PreAuthorize("hasPermission(#id, 'Document', 'DELETE')")
    public void deleteDocument(Long id) {
        if (!documentRepository.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Document not found");
        }
        documentRepository.deleteById(id);
    }
}
