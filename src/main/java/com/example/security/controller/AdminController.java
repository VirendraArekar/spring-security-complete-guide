package com.example.security.controller;

import jakarta.annotation.security.RolesAllowed;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.annotation.Secured;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demonstrates URL-level RBAC combined with @Secured and @RolesAllowed method security.
 */
@RestController
@RequestMapping("/api/v1")
public class AdminController {

    @GetMapping("/admin/dashboard")
    @Secured("ROLE_ADMIN")
    public ResponseEntity<Map<String, String>> adminDashboard() {
        return ResponseEntity.ok(Map.of("message", "Welcome to the Admin Dashboard"));
    }

    @GetMapping("/manager/reports")
    @RolesAllowed({"MANAGER", "ADMIN"})
    public ResponseEntity<Map<String, String>> managerReports() {
        return ResponseEntity.ok(Map.of("message", "Manager & Admin Reports"));
    }
}
