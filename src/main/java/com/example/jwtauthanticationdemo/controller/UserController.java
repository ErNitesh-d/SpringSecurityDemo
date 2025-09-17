package com.example.jwtauthanticationdemo.controller;

import com.example.jwtauthanticationdemo.config.JwtUtil;
import com.example.jwtauthanticationdemo.model.UserEntity;
import com.example.jwtauthanticationdemo.repository.UserRepository;
import com.example.jwtauthanticationdemo.service.UserDetailsServiceImpl;
import io.jsonwebtoken.Jwt;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Map;

@RestController
public class UserController {

    private final UserRepository  userRepository;
    private final JwtUtil    jwtUtil;
    private final UserDetailsServiceImpl userDetailsService;

    @Autowired
    public UserController(UserRepository userRepository, JwtUtil jwtUtil, UserDetailsServiceImpl userDetailsService) {
        this.userRepository = userRepository;
        this.jwtUtil = jwtUtil;
        this.userDetailsService = userDetailsService;
    }


    @GetMapping("/home")
    public String securedHello() {
        return "Hello, you have a valid token!";
    }


    @PostMapping("/refresh")
    public ResponseEntity<?> refreshToken(@RequestBody Map<String, String> request) {
        String refreshToken = request.get("refreshToken");
        try {
            String username = jwtUtil.extractUsername(refreshToken);
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);

            //System.out.println(username);
            //System.out.println(userDetails.getUsername());

            if (jwtUtil.validateToken(refreshToken, userDetails)) {
                String newAccessToken = jwtUtil.generateToken(userDetails);
                return ResponseEntity.ok(Map.of("accessToken", newAccessToken));
            } else {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid refresh token");
            }
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Refresh token expired or invalid");
        }
    }


}