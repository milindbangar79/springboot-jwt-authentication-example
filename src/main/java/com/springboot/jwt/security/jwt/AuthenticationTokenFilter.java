package com.springboot.jwt.security.jwt;

import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.services.UserDetailsSvceImpl;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.LoggerFactory;
import org.slf4j.Logger;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

public class AuthenticationTokenFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(AuthenticationTokenFilter.class);

    private final JWTUtils jwtUtils;
    private final UserDetailsSvceImpl userDetailsSvc;

    public AuthenticationTokenFilter(final JWTUtils jwtUtils, final UserDetailsSvceImpl userDetailsSvc) {
        this.jwtUtils = jwtUtils;
        this.userDetailsSvc = userDetailsSvc;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest httpServletRequest, HttpServletResponse httpServletResponse, FilterChain filterChain) throws ServletException, IOException {

        try {
            String jwt = TokenValidationHelper.parseAuthorizationHeader(httpServletRequest);

            if (StringUtils.isNotEmpty(jwt) && jwtUtils.validateJwtToken(jwt)) {

                String username = jwtUtils.getUserNameFromJwtToken(jwt);

                UserDetails userDetails = userDetailsSvc.loadUserByUsername(username);
                UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(userDetails, null,
                        userDetails.getAuthorities());
                authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(httpServletRequest));

                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        } catch (ServiceException e) {
            log.error("Cannot set user authentication with exception : {} and cause", e,e.getCause());
        }
        filterChain.doFilter(httpServletRequest, httpServletResponse);

    }
}
