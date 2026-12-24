## Springboot JWT Authentication Example

Sample Springboot Based Authentication Application leveraging SpringSecurity

**Stack:** Spring Boot 4.2.1 (Spring Security 7), Java 17+, MongoDB, [Nimbus JOSE + JWT](https://connect2id.com/products/nimbus-jose-jwt) 10.11.1

JWTs are signed with **RS256** using the RSA private key held in the keystore and verified with the matching certificate's public key. No shared secret is kept in the source code.

#### Pre-requiste : In order to Sign the JWT Generated and Decoding

**Create Public and Private Keys**

**_Create PrivateKey and Public Cert for 10 years_** 

```openssl req -newkey rsa:2048 -x509 -keyout cakey.pem -out cacert.pem -days 3650 ```


**Add the Key and Certificate in a JKS**
* Step 1 : create PKCS12 using keys generated , -name is alias for private key

```openssl pkcs12 -export -in cacert.pem -inkey cakey.pem -out identity-new.p12 -name "mykey" ```


* Step 2 : Import PKCS12 to JKS

```keytool -importkeystore -destkeystore identity-new.jks -deststorepass password -srckeystore identity-new.p12 -srcstoretype PKCS12 -srcstorepass password```

* Step 3 : Create a Truststore with Public key

```keytool -import -file cacert.pem -keystore trust.jks -storepass password```

* Step 4 : Place `identity-new.jks` on the classpath (`src/main/resources`) and set the matching values in `application.properties`

| Property | Meaning |
|---|---|
| `auth.app.keyStore.password` | Keystore password |
| `auth.app.privateKey.password` | Private key password |
| `auth.app.privateKey.alias` | Alias of the RSA key entry (`mykey` above) |
| `auth.app.jwtExpirationMs` | Token lifetime in milliseconds |

> **Note:** The keystore and passwords checked into this repository are for the sample only. For real use, supply the keystore and passwords from outside the repo (environment variables / secret manager) and generate your own key pair.

### Authentication Controller Sequence Flows

* Register User Flow (it does not involve JWT signing or validation. The diagram below predates a refactor: `AuthenticationController` now delegates to `UserRegistrationService`, which performs the `RoleRepository`/`UserRepository` calls shown, so the controller no longer touches repositories directly).
  `UserRegistrationService` first checks `existsByUsername` and `existsByEmail`; if either is taken it throws `DuplicateUserException` and `POST /api/auth/signup` responds `400` with `{"message": "Error: Username is already taken!"}` or `"Error: Email is already in use!"`, and nothing is saved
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
        JU->>KS: load keystore, getPrivateKey(alias)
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
    TV-->>F: jwt (or ServiceException if missing / not Bearer)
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
* **Spring Boot 2.7.4 -> 4.2.1:** `javax.*` is now `jakarta.*`; `WebSecurityConfigurerAdapter` was replaced by a `SecurityFilterChain` bean (`WebSecurityConfiguration`); `AuthenticationManager` is built from the `UserDetailsService` and `PasswordEncoder` beans; logging uses SLF4J. These are internal wiring changes and do not alter the request/response sequences above.


## Added Support for ArchUnit To check the Code Architecture and design

**I am using Junit5 dependency to run the tests**

* For more info on ArchUnit --> https://www.archunit.org/
* Documentation --> https://www.archunit.org/userguide/html/000_Index.html

