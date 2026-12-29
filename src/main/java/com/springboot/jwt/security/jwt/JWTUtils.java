package com.springboot.jwt.security.jwt;


import com.springboot.jwt.exception.ServiceException;
import com.springboot.jwt.services.UserDetailsSvcImplementation;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import org.slf4j.LoggerFactory;
import org.slf4j.Logger;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import jakarta.validation.constraints.NotNull;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.util.Date;
import java.util.Set;
import java.util.UUID;

@Component
public class JWTUtils {

    private final int jwtExpirationMs;
    private final String keyStorePath;
    private final String privateKeyPassword;
    private final String keyStorePassword;
    private final String privateKeyAlias;

    public JWTUtils(@Value("${auth.app.jwtExpirationMs}") int jwtExpirationMs,
                    @Value("${auth.app.keyStore.path}") String keyStorePath,
                    @Value("${auth.app.privateKey.password}") String privateKeyPassword,
                    @Value("${auth.app.keyStore.password}") String keyStorePassword,
                    @Value("${auth.app.privateKey.alias}") String privateKeyAlias) {
        this.jwtExpirationMs = jwtExpirationMs;
        this.keyStorePath = keyStorePath;
        this.privateKeyPassword = privateKeyPassword;
        this.keyStorePassword = keyStorePassword;
        this.privateKeyAlias = privateKeyAlias;
    }

    private static final Logger logger = LoggerFactory.getLogger(JWTUtils.class);

    private static final JWSAlgorithm SIGNING_ALGORITHM = JWSAlgorithm.RS256;

    // Loaded lazily from the keystore and cached
    private volatile RSASSASigner signer;
    private volatile RSASSAVerifier verifier;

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
            SignedJWT jwt = new SignedJWT(new JWSHeader(SIGNING_ALGORITHM), claims);
            jwt.sign(getSigner());
            return jwt.serialize();
        } catch (JOSEException | ServiceException e) {
            throw new IllegalStateException("Unable to sign JWT", e);
        }
    }

    public String getUserNameFromJwtToken(String token) {

        try {
            return verify(token).getSubject();
        } catch (ParseException | JOSEException | BadJWTException | ServiceException e) {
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
        } catch (ServiceException e) {
            logger.error("Unable to load verification key: {}", e.getMessage());
        } catch (BadJWTException e) {
            logger.error("JWT token is invalid or expired: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            logger.error("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }

    /**
     * Parses the token, verifies the RS256 signature and validates the claims (expiry etc).
     */
    private JWTClaimsSet verify(String token) throws ParseException, JOSEException, BadJWTException, ServiceException {

        SignedJWT jwt = SignedJWT.parse(token);

        if (!SIGNING_ALGORITHM.equals(jwt.getHeader().getAlgorithm())
                || !jwt.verify(getVerifier())) {
            throw new JOSEException("JWT signature does not match");
        }

        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        new DefaultJWTClaimsVerifier<>(null, Set.of("sub", "exp")).verify(claims, null);
        return claims;
    }

    private RSASSASigner getSigner() throws ServiceException {
        if (signer == null) {
            synchronized (this) {
                if (signer == null) {
                    signer = new RSASSASigner(loadKeyStore().getPrivateKey(privateKeyAlias));
                }
            }
        }
        return signer;
    }

    private RSASSAVerifier getVerifier() throws ServiceException, JOSEException {
        if (verifier == null) {
            synchronized (this) {
                if (verifier == null) {
                    verifier = new RSASSAVerifier((RSAPublicKey) loadKeyStore().getPublicKey(privateKeyAlias));
                }
            }
        }
        return verifier;
    }

    private KeyStoreAccessorHelper loadKeyStore() throws ServiceException {
        return new KeyStoreAccessorHelper(keyStorePath, keyStorePassword, privateKeyPassword);
    }

}
