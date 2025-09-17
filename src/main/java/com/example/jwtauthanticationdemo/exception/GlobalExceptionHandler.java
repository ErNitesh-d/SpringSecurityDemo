package com.example.jwtauthanticationdemo.exception;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(JwtTokenExpiredException.class)
    public ResponseEntity<Map<String, String>> handleExpired(JwtTokenExpiredException ex) {
        return ResponseEntity.status(HttpServletResponse.SC_UNAUTHORIZED)
                .body(Map.of("error", "Token Expired", "message", ex.getMessage()));
    }

    @ExceptionHandler(JwtTokenInvalidException.class)
    public ResponseEntity<Map<String, String>> handleInvalid(JwtTokenInvalidException ex) {
        return ResponseEntity.status(HttpServletResponse.SC_UNAUTHORIZED)
                .body(Map.of("error", "Invalid Token", "message", ex.getMessage()));
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, String>> handleAccessDenied(AccessDeniedException ex) {
        return ResponseEntity.status(HttpServletResponse.SC_FORBIDDEN)
                .body(Map.of("error", "Access Denied", "message", ex.getMessage()));
    }
}


