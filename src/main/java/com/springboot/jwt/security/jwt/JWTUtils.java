package com.springboot.jwt.security.jwt;


import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.services.UserDetailsSvcImplementation;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import javax.validation.constraints.NotNull;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.text.ParseException;
import java.util.Date;
import java.util.Set;
import java.util.UUID;

@Component
public class JWTUtils {

    @Value("${auth.app.jwtExpirationMs}")
    private int jwtExpirationMs;

    @Value("${auth.app.privateKey.password}")
    private String privateKeyPassword;

    @Value("${auth.app.keyStore.password}")
    private String keyStorePassword;

    @Value("${auth.app.privateKey.alias}")
    private String privateKeyAlias;

    private static final Logger logger = LogManager.getLogger(JWTUtils.class);

    //Do not use this approach for actualt implementation. Instead use Key based approach
    private static final String ENCODED_KEY = "SecretKeyToGenJWTsToGenerateTokenWhichWillBeUsedEventuallyToDecodeAndGetSubject";

    /**
     *
     * @param authentication
     * @return String
     */
    public String generateJwtToken(@NotNull Authentication authentication) {

        UserDetailsSvcImplementation userPrincipal = (UserDetailsSvcImplementation) authentication.getPrincipal();
        Date now = new Date();

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(userPrincipal.getUsername())
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + jwtExpirationMs))
                .jwtID(UUID.randomUUID().toString())
                .build();

        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS512), claims);
            jwt.sign(new MACSigner(ENCODED_KEY.getBytes(StandardCharsets.UTF_8)));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Unable to sign JWT", e);
        }
    }

    public String getUserNameFromJwtToken(String token) {

        try {
            return verify(token).getSubject();
        } catch (ParseException | JOSEException | BadJWTException e) {
            throw new IllegalArgumentException("Invalid JWT token: " + e.getMessage(), e);
        }
    }

    /**
     *
     * @param authToken
     * @return boolean
     */
    public boolean validateJwtToken(String authToken) {

        try {
            verify(authToken);
            return true;
        } catch (ParseException e) {
            logger.error("Invalid JWT token: {}", e.getMessage());
        } catch (JOSEException e) {
            logger.error("Invalid JWT signature: {}", e.getMessage());
        } catch (BadJWTException e) {
            logger.error("JWT token is invalid or expired: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            logger.error("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }

    /**
     * Parses the token, verifies the HS512 signature and validates the claims (expiry etc).
     */
    private JWTClaimsSet verify(String token) throws ParseException, JOSEException, BadJWTException {

        SignedJWT jwt = SignedJWT.parse(token);

        if (!JWSAlgorithm.HS512.equals(jwt.getHeader().getAlgorithm())
                || !jwt.verify(new MACVerifier(ENCODED_KEY.getBytes(StandardCharsets.UTF_8)))) {
            throw new JOSEException("JWT signature does not match");
        }

        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        new DefaultJWTClaimsVerifier<>(null, Set.of("sub", "exp")).verify(claims, null);
        return claims;
    }

    /**
     *
     * @throws ServiceException
     */
    private PrivateKey getKey() throws ServiceException{

        KeyStoreAccessorHelper keyStoreAccessorHelper = new KeyStoreAccessorHelper("",keyStorePassword,privateKeyPassword);
        return keyStoreAccessorHelper.getPrivateKey(privateKeyAlias);
    }

}
