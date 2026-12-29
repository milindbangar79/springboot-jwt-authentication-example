package com.springboot.jwt.exception;

/**
 * Thrown when the bearer token is missing from the request or is not of the expected type.
 */
public class TokenException extends ServiceException {

    private static final long serialVersionUID = 1L;

    public TokenException(String message) {
        super(message);
    }
}
