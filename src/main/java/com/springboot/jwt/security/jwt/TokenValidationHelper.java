package com.springboot.jwt.security.jwt;

import com.springboot.jwt.constants.AuthenticationConstants;
import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.exception.TokenException;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.LoggerFactory;
import org.slf4j.Logger;


import jakarta.servlet.http.HttpServletRequest;
import java.util.Arrays;


public class TokenValidationHelper {

    private static final Logger log = LoggerFactory.getLogger(TokenValidationHelper.class);

    /**
     * Empty private constructor
     */
    private TokenValidationHelper(){

    }

    public static String parseAuthorizationHeader(HttpServletRequest request) throws ServiceException {

        String token = request.getHeader(AuthenticationConstants.AUTHORIZATION);

        if(StringUtils.isBlank(token)){
            log.error("Token is missing");
            throw new TokenException(AuthenticationConstants.TOKEN_NOT_PRESENT);
        }

        if(Arrays.asList(token.split(" ")).contains(AuthenticationConstants.AUTHORIZATION_TYPE)){
            return Arrays.asList(token.split(" ")).get(1);
        } else {
            log.error("Token is not of type bearer");
            throw new TokenException(AuthenticationConstants.INVALID_TOKEN);
        }
    }
}
