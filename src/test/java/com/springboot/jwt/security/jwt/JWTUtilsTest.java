package com.springboot.jwt.security.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.springboot.jwt.services.UserDetailsSvcImplementation;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JWTUtilsTest {

    private final JWTUtils jwtUtils = new JWTUtils();

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(jwtUtils, "keyStorePassword", "password");
        ReflectionTestUtils.setField(jwtUtils, "privateKeyPassword", "password");
        ReflectionTestUtils.setField(jwtUtils, "privateKeyAlias", "mykey");
    }

    private Authentication authFor(String username) {
        UserDetailsSvcImplementation principal =
                new UserDetailsSvcImplementation("1", username, "u@example.com", "pw", List.of());
        return new UsernamePasswordAuthenticationToken(principal, null, List.of());
    }

    @Test
    void generatedTokenValidatesAndReturnsSubject() {
        ReflectionTestUtils.setField(jwtUtils, "jwtExpirationMs", 60_000);
        String token = jwtUtils.generateJwtToken(authFor("alice"));

        assertTrue(jwtUtils.validateJwtToken(token));
        assertEquals("alice", jwtUtils.getUserNameFromJwtToken(token));
    }

    @Test
    void expiredTokenIsRejected() {
        ReflectionTestUtils.setField(jwtUtils, "jwtExpirationMs", -60_000);
        assertFalse(jwtUtils.validateJwtToken(jwtUtils.generateJwtToken(authFor("alice"))));
    }

    @Test
    void tamperedTokenIsRejected() {
        ReflectionTestUtils.setField(jwtUtils, "jwtExpirationMs", 60_000);
        String token = jwtUtils.generateJwtToken(authFor("alice"));
        String[] parts = token.split("\\.");
        String forged = parts[0] + "." + parts[1] + "." + "A".repeat(parts[2].length());
        assertFalse(jwtUtils.validateJwtToken(forged));
    }

    @Test
    void tokenSignedWithOtherKeyOrAlgorithmIsRejected() throws Exception {
        ReflectionTestUtils.setField(jwtUtils, "jwtExpirationMs", 60_000);
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject("mallory")
                .expirationTime(new Date(System.currentTimeMillis() + 60_000)).build();
        SignedJWT other = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        other.sign(new MACSigner(new byte[32]));
        assertFalse(jwtUtils.validateJwtToken(other.serialize()));

        // RS256 token signed with a different RSA key
        java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        SignedJWT rogue = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
        rogue.sign(new com.nimbusds.jose.crypto.RSASSASigner(gen.generateKeyPair().getPrivate()));
        assertFalse(jwtUtils.validateJwtToken(rogue.serialize()));
        assertFalse(jwtUtils.validateJwtToken("not-a-jwt"));
        assertFalse(jwtUtils.validateJwtToken(""));
    }
}
