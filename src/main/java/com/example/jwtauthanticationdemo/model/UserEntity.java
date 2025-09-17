package com.example.jwtauthanticationdemo.model;

import jakarta.persistence.*;
import lombok.Data;
// Add this import at the top
import java.time.LocalDateTime;
@Entity
@Table(name = "user_entity")
@Data
public class UserEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String username;
    private String password;
    private String role;

    private String refreshToken;


}
