package ru.yakovlev.jwt.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import ru.yakovlev.jwt.dto.UserDTO;
import ru.yakovlev.jwt.exception.GlobalExceptionHandler;
import ru.yakovlev.jwt.exception.UserNotFoundException;
import ru.yakovlev.jwt.model.Role;
import ru.yakovlev.jwt.service.AuthService;
import ru.yakovlev.jwt.service.OurUserDetailedService;

import java.util.Arrays;
import java.util.List;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class AdminControllerTest {

    private MockMvc mockMvc;
    private ObjectMapper objectMapper;

    @Mock
    private OurUserDetailedService userService;

    @Mock
    private AuthService authService;

    @InjectMocks
    private AdminController adminController;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(adminController)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
        objectMapper = new ObjectMapper();
    }

    @Test
    void getAllUsers_ShouldReturnListOfUsers() throws Exception {
        UserDTO user1 = new UserDTO();
        user1.setId(1L);
        user1.setUsername("user1");
        user1.setEmail("user1@example.com");
        user1.setRole(Role.USER);

        UserDTO user2 = new UserDTO();
        user2.setId(2L);
        user2.setUsername("user2");
        user2.setEmail("user2@example.com");
        user2.setRole(Role.MODERATOR);

        List<UserDTO> users = Arrays.asList(user1, user2);
        when(userService.getAllUsers()).thenReturn(users);

        mockMvc.perform(get("/api/admin/users"))
                .andExpect(status().isOk());
    }

    @Test
    void blockOrUnlockUserAccount_ShouldReturnSuccess_WhenUserExists() throws Exception, UserNotFoundException {
        UserDTO userDTO = new UserDTO();
        userDTO.setId(1L);
        userDTO.setUsername("testuser");
        userDTO.setEmail("test@example.com");
        userDTO.setRole(Role.USER);

        when(userService.blockOrUnblockUser("testuser")).thenReturn(userDTO);

        mockMvc.perform(post("/api/admin/block/testuser")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().string("Account testuser has been unlocked"));
    }

    @Test
    void blockOrUnlockUserAccount_ShouldReturnNotFound_WhenUserDoesNotExist() throws Exception, UserNotFoundException {
        when(userService.blockOrUnblockUser("nonexistent"))
                .thenThrow(new UserNotFoundException("User not found"));

        mockMvc.perform(post("/api/admin/block/nonexistent")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isNotFound())
                .andExpect(content().string("User not found"));
    }

    @Test
    void getStats_ShouldReturnStatistics() throws Exception {
        mockMvc.perform(get("/api/admin/stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeUsers").value(100))
                .andExpect(jsonPath("$.lockedAccounts").value(5))
                .andExpect(jsonPath("$.totalLogins").value(1000));
    }

    @Test
    void getUserById_ShouldReturnUser_WhenUserExists() throws Exception, UserNotFoundException {
        UserDTO userDTO = new UserDTO();
        userDTO.setId(1L);
        userDTO.setUsername("testuser");
        userDTO.setEmail("test@example.com");
        userDTO.setRole(Role.USER);

        when(userService.getUserById(1L)).thenReturn(userDTO);

        mockMvc.perform(get("/api/admin/users/1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(1))
                .andExpect(jsonPath("$.username").value("testuser"))
                .andExpect(jsonPath("$.email").value("test@example.com"));
    }

    @Test
    void getUserById_ShouldReturnNotFound_WhenUserDoesNotExist() throws Exception, UserNotFoundException {
        when(userService.getUserById(999L))
                .thenThrow(new UserNotFoundException("User not found"));

        mockMvc.perform(get("/api/admin/users/999"))
                .andExpect(status().isNotFound())
                .andExpect(content().string("User not found"));
    }

    @Test
    void deleteUser_ShouldReturnNoContent_WhenUserExists() throws Exception, UserNotFoundException {
        doNothing().when(userService).deleteUser(1L);

        mockMvc.perform(delete("/api/admin/users/delete/1"))
                .andExpect(status().isNoContent());
    }

    @Test
    void deleteUser_ShouldReturnNotFound_WhenUserDoesNotExist() throws Exception, UserNotFoundException {
        doThrow(new UserNotFoundException("User not found"))
                .when(userService).deleteUser(999L);

        mockMvc.perform(delete("/api/admin/users/delete/999"))
                .andExpect(status().isNotFound())
                .andExpect(content().string("User not found"));
    }

}