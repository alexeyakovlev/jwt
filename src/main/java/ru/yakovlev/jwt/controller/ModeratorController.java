package ru.yakovlev.jwt.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/moderator")
@RequiredArgsConstructor
@PreAuthorize("hasAnyRole('MODERATOR', 'SUPER_ADMIN')")
public class ModeratorController {

    @GetMapping("/content")
    public ResponseEntity<Map<String, String>> getContent() {
        return ResponseEntity.ok(Map.of(
                "message", "This is moderator content",
                "access", "Only moderators and admins can see this"
        ));
    }

    @PostMapping("/approve/{id}")
    @PreAuthorize("hasRole('MODERATOR')")
    public ResponseEntity<String> approveContent(@PathVariable Long id) {
        return ResponseEntity.ok("Content " + id + " approved");
    }

    @PostMapping("/reject/{id}")
    @PreAuthorize("hasRole('MODERATOR')")
    public ResponseEntity<String> rejectContent(@PathVariable Long id) {
        return ResponseEntity.ok("Content " + id + " rejected");
    }
}