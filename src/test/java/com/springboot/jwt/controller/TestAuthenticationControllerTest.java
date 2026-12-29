package com.springboot.jwt.controller;

import com.springboot.jwt.exception.GlobalExceptionHandler;
import com.springboot.jwt.security.jwt.JWTUtils;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TestAuthenticationControllerTest {

    private final MockMvc mockMvc = MockMvcBuilders
            .standaloneSetup(new TestAuthenticationController(mock(JWTUtils.class)))
            .setControllerAdvice(new GlobalExceptionHandler())
            .build();

    @Test
    void verifyWithoutTokenReturns401ProblemDetail() throws Exception {
        mockMvc.perform(post("/api/test/verify"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Authentication token is missing or invalid."));
    }
}
