package com.example.jwtauthanticationdemo.controller;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class PasswordGenerator {
    public static void main(String[] args) {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
        String hashedPassword = encoder.encode("1111");
        System.out.println("Hashed Password: " + hashedPassword);
    }
}
