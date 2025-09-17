package com.example.jwtauthanticationdemo.model;


import lombok.Data;

@Data
public class LoginRequest {
    private String username;
    private String password;

}