package com.springboot.jwt.controller;

import com.springboot.jwt.exception.DuplicateUserException;
import com.springboot.jwt.security.jwt.JWTUtils;
import com.springboot.jwt.services.UserRegistrationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthenticationControllerSignupTest {

    private static final String BODY = "{\"username\":\"alice\",\"email\":\"alice@example.com\",\"password\":\"secret123\"}";

    private final UserRegistrationService registrationService = mock(UserRegistrationService.class);
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new AuthenticationController(
                mock(AuthenticationManager.class), registrationService, mock(JWTUtils.class))).build();
    }

    @Test
    void signupSucceedsForNewUser() throws Exception {
        mockMvc.perform(post("/api/auth/signup").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("User registered successfully!"));
    }

    @Test
    void signupReturns400ForDuplicate() throws Exception {
        doThrow(new DuplicateUserException("Error: Username is already taken!"))
                .when(registrationService).register(org.mockito.ArgumentMatchers.any());

        mockMvc.perform(post("/api/auth/signup").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Error: Username is already taken!"));
    }
}
