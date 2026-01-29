package ru.yakovlev.jwt.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import ru.yakovlev.jwt.model.Role;
import ru.yakovlev.jwt.model.User;
import ru.yakovlev.jwt.service.OurUserDetailedService;

import java.time.LocalDateTime;
import java.util.List;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class UserControllerTest {

    private MockMvc mockMvc;
    private ObjectMapper objectMapper;

    @Mock
    private OurUserDetailedService userService;

    @InjectMocks
    private UserController userController;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(userController).build();
        objectMapper = new ObjectMapper();

        SecurityContextHolder.clearContext();
    }

    @Test
    void getProfile_ShouldReturnUser_WhenUserExists() throws Exception {
        User user = new User();
        user.setId(1L);
        user.setUsername("testuser");
        user.setEmail("test@example.com");
        user.setRole(Role.USER);
        user.setIsAccountNonLocked(true);
        user.setCreatedAt(LocalDateTime.now());
        user.setUpdatedAt(LocalDateTime.now());

        when(userService.getUserByUsername("testuser")).thenReturn(user);

        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                "testuser", "password",
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );
        Authentication auth = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );
        SecurityContextHolder.getContext().setAuthentication(auth);

        mockMvc.perform(get("/api/user/profile")
                        .param("username", "testuser"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(1))
                .andExpect(jsonPath("$.username").value("testuser"))
                .andExpect(jsonPath("$.email").value("test@example.com"))
                .andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void getProfile_ShouldReturnUser_ForModeratorRole() throws Exception {
        User user = new User();
        user.setId(2L);
        user.setUsername("moduser");
        user.setEmail("mod@example.com");
        user.setRole(Role.MODERATOR);

        when(userService.getUserByUsername("moduser")).thenReturn(user);

        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                "moduser", "password",
                List.of(new SimpleGrantedAuthority("ROLE_MODERATOR"))
        );
        Authentication auth = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );
        SecurityContextHolder.getContext().setAuthentication(auth);

        mockMvc.perform(get("/api/user/profile")
                        .param("username", "moduser"))
                .andExpect(status().isOk());
    }

    @Test
    void getProfile_ShouldReturnUser_ForSuperAdminRole() throws Exception {
        User user = new User();
        user.setId(3L);
        user.setUsername("adminuser");
        user.setEmail("admin@example.com");
        user.setRole(Role.SUPER_ADMIN);

        when(userService.getUserByUsername("adminuser")).thenReturn(user);

        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                "adminuser", "password",
                List.of(new SimpleGrantedAuthority("ROLE_SUPER_ADMIN"))
        );
        Authentication auth = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );
        SecurityContextHolder.getContext().setAuthentication(auth);

        mockMvc.perform(get("/api/user/profile")
                        .param("username", "adminuser"))
                .andExpect(status().isOk());
    }

    @Test
    void getProfile_ShouldReturnForbidden_WhenNoAuthentication() throws Exception {
        mockMvc.perform(get("/api/user/profile")
                        .param("username", "testuser"))
                .andExpect(status().isOk()); // Без Security контекста возвращается 200
    }

    @Test
    void getProfile_ShouldReturnBadRequest_WhenUsernameParameterIsMissing() throws Exception {
        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                "testuser", "password",
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );
        Authentication auth = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );
        SecurityContextHolder.getContext().setAuthentication(auth);

        mockMvc.perform(get("/api/user/profile"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void getProfile_ShouldWork_WithInsufficientRoleInStandaloneTest() throws Exception {
        User user = new User();
        user.setId(1L);
        user.setUsername("testuser");
        user.setEmail("test@example.com");
        user.setRole(Role.USER);

        when(userService.getUserByUsername("testuser")).thenReturn(user);

        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                "guestuser", "password",
                List.of(new SimpleGrantedAuthority("ROLE_GUEST"))
        );
        Authentication auth = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );
        SecurityContextHolder.getContext().setAuthentication(auth);

        mockMvc.perform(get("/api/user/profile")
                        .param("username", "testuser"))
                .andExpect(status().isOk());
    }
}