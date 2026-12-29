## Springboot JWT Authentication Example

Sample Springboot Based Authentication Application leveraging SpringSecurity

**Stack:** Spring Boot 4.2.1 (Spring Security 7), Java 25, MongoDB, [Nimbus JOSE + JWT](https://connect2id.com/products/nimbus-jose-jwt) 10.11.1

JWTs are signed with **RS256** using the RSA private key held in an external keystore and verified with the matching certificate's public key. No secret or key material is kept in the repository.

> **Why the conventions here look the way they do:** see [docs/SPRING_BOOT_4_PARADIGMS.md](docs/SPRING_BOOT_4_PARADIGMS.md).

#### Pre-requisite : a signing key (never committed)

Tokens are signed with an RSA key held in a PKCS12 keystore that lives **outside the repository** (`*.p12`, `*.jks`, `*.pem` and `*.key` are git-ignored).

**Generate a key pair**

```AUTH_KEYSTORE_PASSWORD='<strong unique password>' scripts/generate-keystore.sh ./keystore/jwt-signing.p12```

**Run the application with the key supplied through the environment** (there are deliberately no defaults for the secrets, so startup fails if one is missing):

| Environment variable | Property | Meaning |
|---|---|---|
| `AUTH_KEYSTORE_PATH` | `auth.app.keyStore.path` | Path of the PKCS12 keystore (`classpath:` is also accepted for tests) |
| `AUTH_KEYSTORE_PASSWORD` | `auth.app.keyStore.password` | Keystore password |
| `AUTH_PRIVATE_KEY_PASSWORD` | `auth.app.privateKey.password` | Private key password (PKCS12 uses the same password as the keystore) |
| `AUTH_PRIVATE_KEY_ALIAS` | `auth.app.privateKey.alias` | Alias of the key entry (default `jwt-signing`) |
| - | `auth.app.jwtExpirationMs` | Token lifetime in milliseconds |

Rotate the key by generating a new keystore and redeploying; tokens signed with the old key stop validating.
In production, inject these from your secret manager. Install the secret-scanning hook once with `pre-commit install`.

**Requirements:** Java 25, MongoDB on `localhost:27017` (see `application.yml`).

**Operations:** `/actuator/health/liveness` and `/actuator/health/readiness` are public, no other actuator endpoint is exposed, and request handling runs on virtual threads. Errors are returned as RFC 9457 Problem Details.

### Authentication Controller Sequence Flows

* Register User Flow (it does not involve JWT signing or validation. The diagram below predates a refactor: `AuthenticationController` now delegates to `UserRegistrationService`, which performs the `RoleRepository`/`UserRepository` calls shown, so the controller no longer touches repositories directly).
  `UserRegistrationService` first checks `existsByUsername` and `existsByEmail`; if either is taken it throws `DuplicateUserException` and `POST /api/auth/signup` responds `409` with a Problem Details body (`detail`: `Error: Username is already taken!` or `Error: Email is already in use!`), and nothing is saved
![](images/RegisterUserFlow.png)

* Authenticate User Flow (the original diagram below only shows the controller-level calls; the detailed flow with the keystore-based signing is in the Mermaid diagram that follows)
![](images/AuthenticateUserFlow.png)

#### Authenticate User (sign-in) - detailed flow

```mermaid
sequenceDiagram
    actor Client
    participant AC as AuthenticationController
    participant AM as AuthenticationManager
    participant UDS as UserDetailsSvceImpl
    participant DB as UserRepository (MongoDB)
    participant JU as JWTUtils
    participant KS as KeyStoreAccessorHelper

    Client->>AC: POST /api/auth/signin (username, password)
    AC->>AM: authenticate(username, password)
    AM->>UDS: loadUserByUsername
    UDS->>DB: findByUsername
    DB-->>UDS: User
    UDS-->>AM: UserDetails
    AM-->>AC: Authentication (BCrypt password matched)
    AC->>JU: generateJwtToken(authentication)
    opt first call only (signer is cached afterwards)
        JU->>KS: load keystore from AUTH_KEYSTORE_PATH, getPrivateKey(alias)
        KS-->>JU: RSA PrivateKey
    end
    JU->>JU: build claims (sub, iat, exp, jti) and sign with RS256
    JU-->>AC: signed JWT
    AC-->>Client: 200 JwtResponse (token, id, username, email, roles)
```

#### Authenticated request - token validation flow

```mermaid
sequenceDiagram
    actor Client
    participant F as AuthenticationTokenFilter
    participant TV as TokenValidationHelper
    participant JU as JWTUtils
    participant KS as KeyStoreAccessorHelper
    participant UDS as UserDetailsSvceImpl
    participant C as Controller (@PreAuthorize)

    Client->>F: request with "Authorization: Bearer <jwt>"
    F->>TV: parseAuthorizationHeader
    TV-->>F: jwt (or TokenException if missing / not Bearer)
    F->>JU: validateJwtToken(jwt)
    opt first call only (verifier is cached afterwards)
        JU->>KS: load keystore, getPublicKey(alias)
        KS-->>JU: RSA PublicKey
    end
    JU->>JU: parse, require alg = RS256, verify signature, check exp and sub
    JU-->>F: true / false
    F->>JU: getUserNameFromJwtToken(jwt)
    F->>UDS: loadUserByUsername
    UDS-->>F: UserDetails
    F->>F: set Authentication in SecurityContext
    F->>C: continue filter chain
    C-->>Client: response (401 via AuthenticationEntryPointJwt if unauthenticated)
```

If the header is missing or the token is invalid, the filter does not set an `Authentication` and lets the chain continue; protected endpoints then return 401, while `/api/auth/**` and `/api/test/**` stay public.

### Migration notes

* **jjwt replaced with Nimbus JOSE + JWT** because of an unpatched high-severity vulnerability in jjwt. The only code affected is `JWTUtils`; its public methods are unchanged, so the controller and filter flows are the same.
* **Signing changed from HS512 (hardcoded shared secret) to RS256 (keystore key pair).** Tokens issued before this change no longer validate, so users must sign in again. Validation only accepts RS256, which blocks algorithm-confusion attacks.
* **Secrets removed from the repository and rotated:** the old keystore, private key and `password` / `password` settings were deleted and the key pair must be regenerated (see above). Tokens signed with the old key no longer validate.
* **Signup conflicts now return `409`** (Problem Details) instead of `400`; missing or malformed bearer tokens on `/api/test/verify` return `401`; unexpected failures return a generic `500` that never echoes the exception message.
* **DTOs are records**; `POST /api/auth/signup` still accepts the legacy `"role"` key as an alias of `"roles"`.
* **Spring Boot 2.7.4 -> 4.2.1:** `javax.*` is now `jakarta.*`; `WebSecurityConfigurerAdapter` was replaced by a `SecurityFilterChain` bean (`WebSecurityConfiguration`); `AuthenticationManager` is built from the `UserDetailsService` and `PasswordEncoder` beans; logging uses SLF4J. These are internal wiring changes and do not alter the request/response sequences above.


## Added Support for ArchUnit To check the Code Architecture and design

**I am using Junit5 dependency to run the tests**

* For more info on ArchUnit --> https://www.archunit.org/
* Documentation --> https://www.archunit.org/userguide/html/000_Index.html

