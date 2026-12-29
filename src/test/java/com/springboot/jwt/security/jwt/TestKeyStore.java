package com.springboot.jwt.security.jwt;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/**
 * Generates a throwaway PKCS12 keystore with keytool so no key material has to live in the repository.
 */
final class TestKeyStore {

    static final String PASSWORD = "test-only-password";
    static final String ALIAS = "jwt-signing";

    private TestKeyStore() {
    }

    static Path create(Path directory) throws IOException, InterruptedException {
        Path keystore = directory.resolve("test-keystore.p12");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process process = new ProcessBuilder(keytool, "-genkeypair", "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "1", "-dname", "CN=test", "-storetype", "PKCS12", "-keystore", keystore.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD)
                .redirectErrorStream(true).start();
        if (!process.waitFor(60, TimeUnit.SECONDS) || process.exitValue() != 0) {
            throw new IllegalStateException("keytool failed: " + new String(process.getInputStream().readAllBytes()));
        }
        return keystore;
    }
}
