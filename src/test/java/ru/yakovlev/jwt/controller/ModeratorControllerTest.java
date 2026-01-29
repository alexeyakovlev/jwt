package ru.yakovlev.jwt.controller;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class ModeratorControllerTest {

    private MockMvc mockMvc;

    @InjectMocks
    private ModeratorController moderatorController;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(moderatorController).build();
    }

    @Test
    @WithMockUser(roles = "MODERATOR")
    void getContent_ShouldReturnContent_ForModeratorRole() throws Exception {
        mockMvc.perform(get("/api/moderator/content")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("This is moderator content"))
                .andExpect(jsonPath("$.access").value("Only moderators and admins can see this"));
    }

    @Test
    @WithMockUser(roles = "SUPER_ADMIN")
    void getContent_ShouldReturnContent_ForSuperAdminRole() throws Exception {
        mockMvc.perform(get("/api/moderator/content")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("This is moderator content"))
                .andExpect(jsonPath("$.access").value("Only moderators and admins can see this"));
    }

    @Test
    @WithMockUser(roles = "USER")
    void getContent_ShouldReturnForbidden_ForUserRole() throws Exception {
        mockMvc.perform(get("/api/moderator/content")
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "MODERATOR")
    void approveContent_ShouldWork_ForModeratorRole() throws Exception {
        mockMvc.perform(post("/api/moderator/approve/123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().string("Content 123 approved"));
    }

    @Test
    @WithMockUser(roles = "SUPER_ADMIN")
    void approveContent_ShouldReturnForbidden_ForSuperAdminRole() throws Exception {
        mockMvc.perform(post("/api/moderator/approve/123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "USER")
    void approveContent_ShouldReturnForbidden_ForUserRole() throws Exception {
        mockMvc.perform(post("/api/moderator/approve/123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "MODERATOR")
    void rejectContent_ShouldWork_ForModeratorRole() throws Exception {
        mockMvc.perform(post("/api/moderator/reject/456")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().string("Content 456 rejected"));
    }

    @Test
    @WithMockUser(roles = "SUPER_ADMIN")
    void rejectContent_ShouldReturnForbidden_ForSuperAdminRole() throws Exception {
        mockMvc.perform(post("/api/moderator/reject/456")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    void getContent_ShouldReturnUnauthorized_WhenNotAuthenticated() throws Exception {
        mockMvc.perform(get("/api/moderator/content")
                        .with(csrf()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithMockUser(roles = "MODERATOR")
    void approveContent_ShouldHandleDifferentIds() throws Exception {
        mockMvc.perform(post("/api/moderator/approve/999")
                        .contentType(MediaType.APPLICATION_JSON)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().string("Content 999 approved"));
    }
}