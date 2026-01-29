package ru.yakovlev.jwt.dto;

import lombok.Data;
import ru.yakovlev.jwt.model.Role;

@Data
public class UserDTO {

    private Long id;

    private String username;

    private String email;

    private Role role;
}