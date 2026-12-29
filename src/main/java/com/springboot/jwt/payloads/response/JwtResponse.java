package com.springboot.jwt.payloads.response;

import java.util.List;

public record JwtResponse(String accessToken, String tokenType, String id, String username, String email, List<String> roles) {

    public JwtResponse(String accessToken, String id, String username, String email, List<String> roles) {
        this(accessToken, "Bearer", id, username, email, roles);
    }
}
