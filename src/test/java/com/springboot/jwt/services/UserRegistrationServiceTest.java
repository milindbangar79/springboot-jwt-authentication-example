package com.springboot.jwt.services;

import com.springboot.jwt.exception.DuplicateUserException;
import com.springboot.jwt.models.Role;
import com.springboot.jwt.models.RoleEnum;
import com.springboot.jwt.models.User;
import com.springboot.jwt.payloads.request.SignUpRequest;
import com.springboot.jwt.repository.RoleRepository;
import com.springboot.jwt.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UserRegistrationServiceTest {

    private final UserRepository userRepository = mock(UserRepository.class);
    private final RoleRepository roleRepository = mock(RoleRepository.class);
    private final PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
    private final UserRegistrationService service =
            new UserRegistrationService(userRepository, roleRepository, passwordEncoder);

    private SignUpRequest request() {
        SignUpRequest request = new SignUpRequest();
        request.setUsername("alice");
        request.setEmail("alice@example.com");
        request.setPassword("secret");
        return request;
    }

    @Test
    void duplicateUsernameIsRejectedAndNothingIsSaved() {
        when(userRepository.existsByUsername("alice")).thenReturn(true);

        DuplicateUserException e = assertThrows(DuplicateUserException.class, () -> service.register(request()));

        assertEquals("Error: Username is already taken!", e.getMessage());
        verify(userRepository, never()).save(any());
    }

    @Test
    void duplicateEmailIsRejectedAndNothingIsSaved() {
        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(true);

        DuplicateUserException e = assertThrows(DuplicateUserException.class, () -> service.register(request()));

        assertEquals("Error: Email is already in use!", e.getMessage());
        verify(userRepository, never()).save(any());
    }

    @Test
    void newUserIsSaved() throws Exception {
        when(userRepository.existsByUsername("alice")).thenReturn(false);
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(false);
        when(passwordEncoder.encode("secret")).thenReturn("hashed");
        when(roleRepository.findByName(RoleEnum.ROLE_USER)).thenReturn(Optional.of(new Role()));

        service.register(request());

        verify(userRepository).save(any(User.class));
    }
}
