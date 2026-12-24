package com.springboot.jwt.controller;

import com.springboot.jwt.exception.DuplicateUserException;
import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.payloads.request.LoginRequest;
import com.springboot.jwt.payloads.request.SignUpRequest;
import com.springboot.jwt.payloads.response.JwtResponse;
import com.springboot.jwt.payloads.response.MessageResponse;
import com.springboot.jwt.security.jwt.JWTUtils;
import com.springboot.jwt.services.UserDetailsSvcImplementation;
import com.springboot.jwt.services.UserRegistrationService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;
import java.util.List;
import java.util.stream.Collectors;

@RestController
@CrossOrigin(origins = "*", maxAge = 3600)
@RequestMapping("/api/auth")
public class AuthenticationController {

    private final AuthenticationManager authenticationManager;
    private final UserRegistrationService userRegistrationService;
    private final JWTUtils jwtUtils;

    public AuthenticationController(final AuthenticationManager authenticationManager, final UserRegistrationService userRegistrationService, final JWTUtils jwtUtils) {
        this.authenticationManager = authenticationManager;
        this.userRegistrationService = userRegistrationService;
        this.jwtUtils = jwtUtils;
    }

    @PostMapping("/signin")
    public ResponseEntity<?> authenticateUser(@Valid @RequestBody LoginRequest loginRequest) {

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));

        SecurityContextHolder.getContext().setAuthentication(authentication);
        String jwt = jwtUtils.generateJwtToken(authentication);

        UserDetailsSvcImplementation userDetails = (UserDetailsSvcImplementation) authentication.getPrincipal();
        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        return ResponseEntity.ok(new JwtResponse(jwt,
                userDetails.getId(),
                userDetails.getUsername(),
                userDetails.getEmail(),
                roles));
    }

    @PostMapping("/signup")
    public ResponseEntity<MessageResponse> registerUser(@Valid @RequestBody SignUpRequest signUpRequest) throws ServiceException {

        try {
            userRegistrationService.register(signUpRequest);
        } catch (DuplicateUserException e) {
            return ResponseEntity.badRequest().body(new MessageResponse(e.getMessage()));
        }
        return ResponseEntity.ok(new MessageResponse("User registered successfully!"));
    }

    @PostMapping("/logout")
    @PreAuthorize("hasRole('USER') or hasRole('MODERATOR') or hasRole('ADMIN')")
    public ResponseEntity<MessageResponse> logoutUser() {
        SecurityContext securityContext = SecurityContextHolder.getContext();
        securityContext.setAuthentication(null);
        return ResponseEntity.ok(new MessageResponse("logout successful"));
    }
}
