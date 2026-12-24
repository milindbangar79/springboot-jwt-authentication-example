package com.springboot.jwt.exception;

/**
 * Thrown when a sign up request uses a username or email that is already registered.
 */
public class DuplicateUserException extends ServiceException {

    private static final long serialVersionUID = 1L;

    public DuplicateUserException(String message) {
        super(message);
    }
}
