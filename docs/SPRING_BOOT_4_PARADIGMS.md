# Why we follow the Spring Boot 4.2 paradigms

This project runs on **Spring Boot 4.2.1 / Spring Framework 7.1 / Java 25**. Boot 4 and Java 25 retired or
deprecated several habits that most Spring 2.x/3.x code still uses. This page says what we do instead, **why**,
and where it shows up in this repository. It is based on *"Spring Boot 4 + Java 25: 20 Things to Stop Doing in
2027"* (Navya Devadiga, Javarevisited, Dec 2026). Figures quoted from that article are the author's
measurements; everything marked *(verified here)* was checked against this codebase.

## The short version

| Stop doing | Do this instead | Why it matters |
|---|---|---|
| Committing keys and passwords | Load secrets from the environment; keep keystores out of git | Git keeps every version. A secret removed in a later commit is still in history and in every clone. |
| Returning exception messages or stack traces | RFC 9457 **Problem Details**, `include-message=never` | Default error pages and "return the exception" handlers leak SQL, schema and framework versions. |
| `/actuator/health` as a liveness probe | `/actuator/health/liveness` and `/readiness` | The aggregate endpoint includes the database, so a slow DB restarts every pod. |
| Default JVM heap in containers | `-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError` | The default heap is 25% of the container. The article measured 740 ms of GC vs 359 ms after the change. |
| Tuning request thread pools | `spring.threads.virtual.enabled=true` (Java 21+) | Removes the 200-thread ceiling. Size the real limits (DB pool, downstream services) instead. |
| Getter/setter DTOs (or Lombok `@Data`) | Java **records** | Immutable, no boilerplate, work with Jackson and Bean Validation, no annotation processor. |
| Jackson 2 imports (`com.fasterxml.jackson.databind`) | Jackson 3 (`tools.jackson.databind`) | Boot 4 uses Jackson 3. Annotations kept their package, so code compiles and then fails at runtime in custom serializers. |
| `RestTemplate`, Feign | `RestClient`, `@HttpExchange` interfaces | `RestTemplate` is deprecated; declarative clients are built in, on top of `RestClient`. Always set connect and read timeouts. |
| `spring-retry` | `@Retryable` / `@ConcurrencyLimit` (`@EnableResilientMethods`) | In Spring Framework 7 core: backoff, jitter, exception filters, no extra dependency. |
| Hand-written `/v1/`, `/v2/` controllers | `version = "..."` on request mappings | First-class API versioning, configured once. |
| `ThreadLocal` request context | `ScopedValue` | Bound for one call and unbound automatically, so it cannot leak between pooled requests. |
| `@MockBean` / `@SpyBean` | `@MockitoBean` / `@MockitoSpyBean` | The old annotations are removed in Boot 4. |
| `Thread.sleep` in tests | Awaitility or `Future.get(timeout)`, an injected `Clock` | Sleeps are flaky on slow build agents. |
| `YYYY` in date patterns | `uuuu` or `DateTimeFormatter.ISO_LOCAL_DATE` | `YYYY` is the week-based year and prints 2027 in late December 2026. |
| Trusting `X-Forwarded-For` from anyone | `server.forward-headers-strategy=native` and list your proxies in `server.tomcat.remoteip.internal-proxies` | A spoofed header bypasses IP allow-lists and per-IP rate limits. |
| Old embedded Tomcat | Keep Boot current; check `tomcat-embed-core` in the built artifact | Request-smuggling CVEs such as CVE-2023-45648 are exploited in the wild. |
| `REQUIRES_NEW` audit writes inside a transaction | Write the audit from the caller, after the outcome is known | One request ends up holding two connections, and the audit can say SUCCESS for a rolled-back payment. |
| Staying on Boot 4.0 | Boot 4.1 / 4.2 | Open-source support for 4.0 ends on 31 Dec 2026. |

## How this repository applies it

| Paradigm | Where (verified here) |
|---|---|
| Secrets out of git | `application.properties` reads `AUTH_KEYSTORE_PATH`, `AUTH_KEYSTORE_PASSWORD`, `AUTH_PRIVATE_KEY_PASSWORD` with **no defaults**, so startup fails if one is missing. `*.p12`, `*.jks`, `*.pem`, `*.key` are git-ignored, `scripts/generate-keystore.sh` creates a key pair, and `.pre-commit-config.yaml` runs gitleaks. |
| Problem Details | `GlobalExceptionHandler` returns `409` for duplicate users, `401` for a missing token and a generic `500` that never echoes the exception message. Enabled in `application.properties`. |
| Probes | `spring-boot-starter-actuator`, only `health` exposed, probes enabled, `/actuator/health/**` public in `WebSecurityConfiguration`. Covered by `ActuatorProbesTest`. |
| Container heap | The Jib `jvmFlags` in `pom.xml`, with base image `eclipse-temurin:25-jre`. |
| Virtual threads | `spring.threads.virtual.enabled=true`, Java 25 in `pom.xml` and CI. |
| Records | `LoginRequest`, `SignUpRequest`, `JwtResponse`, `MessageResponse`. `SignUpRequest` keeps accepting the legacy `"role"` key through `@JsonAlias`. |
| Jackson 3 | Only `com.fasterxml.jackson.annotation` is imported. An ArchUnit rule bans `com.fasterxml.jackson.databind`. |
| No `Thread.sleep` in tests | ArchUnit rule `no_thread_sleep`. |
| Tomcat | Resolved to `tomcat-embed-core` 11.0.30 via Boot 4.2.1. Dependabot is enabled. |
| No inert `@Transactional` | Removed from `UserDetailsSvceImpl`: no Mongo transaction manager is configured, so it did nothing. |

**Not applicable today** (no code uses them), but the rule stands for new code: `RestTemplate`/Feign, retries, own
thread pools, `ThreadLocal`, `REQUIRES_NEW`, API versioning, forwarded headers, date patterns, `@MockBean`.

## Team conventions for new code

1. New HTTP calls use `RestClient` or an `@HttpExchange` interface, with explicit timeouts.
2. DTOs are records. Lombok is not added.
3. Errors are Problem Details. Never put `e.getMessage()` of an unexpected exception in a response.
4. Request-scoped context uses `ScopedValue`, not `ThreadLocal`.
5. Retries and concurrency limits use Spring's `@Retryable` / `@ConcurrencyLimit`.
6. Tests use `@MockitoBean`, wait on outcomes (no sleeping) and inject a `Clock`.
7. Secrets come from the environment or secret manager. Rotate first if one ever reaches a remote.
8. Dates use `uuuu`, never `YYYY`.
9. Constructor injection only (enforced by ArchUnit).

## Known limits

* With virtual threads the **MongoDB connection pool** still bounds concurrent queries. Size `maxPoolSize` and
  consider a concurrency limit in front of it.
* This service has no liveness/readiness consumer defined in the repo. The probes are ready for Kubernetes, but
  nothing here deploys it.
* The Jib image is not built in CI (`-Djib.skip=true`), so the container settings are not exercised there.
