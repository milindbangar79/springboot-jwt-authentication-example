package com.springboot.jwt.services;

import com.springboot.jwt.exception.DuplicateUserException;
import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.models.Role;
import com.springboot.jwt.models.RoleEnum;
import com.springboot.jwt.models.User;
import com.springboot.jwt.payloads.request.SignUpRequest;
import com.springboot.jwt.repository.RoleRepository;
import com.springboot.jwt.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashSet;
import java.util.Set;

@Service
public class UserRegistrationService {

    private static final Logger log = LoggerFactory.getLogger(UserRegistrationService.class);

    private static final String EXCEPTION_MESSAGE = "Exception Received While Processing Request {} with exception {}";
    private static final String USERNAME_ALREADY_TAKEN = "Error: Username is already taken!";
    private static final String EMAIL_ALREADY_IN_USE = "Error: Email is already in use!";
    private static final String ERROR_ROLE_IS_NOT_FOUND = "Error: Role is not found.";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    public UserRegistrationService(final UserRepository userRepository, final RoleRepository roleRepository, final PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public void register(SignUpRequest signUpRequest) throws ServiceException {

        if (Boolean.TRUE.equals(userRepository.existsByUsername(signUpRequest.getUsername()))) {
            throw new DuplicateUserException(USERNAME_ALREADY_TAKEN);
        }
        if (Boolean.TRUE.equals(userRepository.existsByEmail(signUpRequest.getEmail()))) {
            throw new DuplicateUserException(EMAIL_ALREADY_IN_USE);
        }

        // Create new user's account
        User user = new User(signUpRequest.getUsername(),
                signUpRequest.getEmail(),
                passwordEncoder.encode(signUpRequest.getPassword()));

        Set<String> strRoles = signUpRequest.getRoles();
        Set<Role> roles = new HashSet<>();

        if (strRoles == null) {
            roles.add(findRole(RoleEnum.ROLE_USER));
        } else {
            strRoles.forEach(role -> {
                switch (role) {
                    case "admin":
                        roles.add(findRoleOrLog(RoleEnum.ROLE_ADMIN));
                        break;
                    case "mod":
                        roles.add(findRoleOrLog(RoleEnum.ROLE_MODERATOR));
                        break;
                    default:
                        roles.add(findRoleOrLog(RoleEnum.ROLE_USER));
                }
            });
        }

        user.setRoles(roles);
        userRepository.save(user);
    }

    private Role findRoleOrLog(RoleEnum roleEnum) {
        try {
            return findRole(roleEnum);
        } catch (ServiceException e) {
            log.error(EXCEPTION_MESSAGE, new ServiceException(ERROR_ROLE_IS_NOT_FOUND), e.getMessage());
            return null;
        }
    }

    private Role findRole(RoleEnum roleEnum) throws ServiceException {
        return roleRepository.findByName(roleEnum)
                .orElseThrow(() -> new ServiceException(ERROR_ROLE_IS_NOT_FOUND));
    }
}
