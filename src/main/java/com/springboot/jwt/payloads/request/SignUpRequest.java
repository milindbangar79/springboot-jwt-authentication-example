package com.springboot.jwt.payloads.request;

import com.fasterxml.jackson.annotation.JsonAlias;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.Set;

public record SignUpRequest(
        @NotBlank @Size(min = 3, max = 20) String username,
        @NotBlank @Size(max = 50) @Email String email,
        // "role" is accepted as well because the previous setter was named setRole
        @JsonAlias("role") Set<String> roles,
        @NotBlank @Size(min = 6, max = 40) String password) {
}
