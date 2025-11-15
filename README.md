# TP 2 JWT – Implémentation avec Spring Boot

Ce TP est un projet montrant comment sécuriser une API REST avec **Spring Boot**, **Spring Security** et des **JSON Web Tokens (JWT)**.

## Structure générale

- `SecurityConfig.java` : configuration de la sécurité HTTP et des filtres.
- `JwtAuthFilter.java` : filtre exécuté à chaque requête pour valider le JWT.
- `JwtService.java` : génération, signature et validation des tokens.
- `MyUserDetailsService.java` : définition d’utilisateurs en mémoire.
- `AuthController.java` : endpoints d’authentification et endpoint protégé.
- `AuthRequest` / `AuthResponse` : objets simples pour la requête et la réponse de login.
- `application.properties` : configuration de l’application et des paramètres JWT.
- `.env` : fichier d’exemple contenant la variable d’environnement `APP_JWT_SECRET` utilisée pour le secret JWT.

## Détails par Class

- `SecurityConfig` (`src/main/java/ma/enset/jwt/security/SecurityConfig.java`)
  - Désactive le CSRF (utile pour une API stateless).
  - Définit la session en mode **STATELESS** pour travailler exclusivement avec des JWT.
  - Autorise sans authentification toutes les requêtes sur `/api/auth/**`.
  - Exige une authentification pour toute autre requête.
  - Ajoute le filtre `JwtAuthFilter` avant `UsernamePasswordAuthenticationFilter`.
  - Expose un `AuthenticationManager` utilisé par le contrôleur pour authentifier les identifiants.
  - Extrait de code :

    ```java
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(reg -> reg
                        .requestMatchers("/api/auth/**").permitAll()
                        .anyRequest().authenticated()
                )
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
    ```

- `JwtAuthFilter` (`src/main/java/ma/enset/jwt/security/jwt/JwtAuthFilter.java`)
  - Intercepte chaque requête HTTP (hérite de `OncePerRequestFilter`).
  - Récupère l’en-tête `Authorization` et vérifie le préfixe `Bearer `.
  - Extrait le token, récupère le username via `JwtService.extractUsername`.
  - Charge l’utilisateur via `UserDetailsService`.
  - Vérifie la validité du token (`JwtService.isTokenValid`).
  - Si valide, crée un `UsernamePasswordAuthenticationToken` et le place dans le `SecurityContext`.
  - Extrait de code :

    ```java
    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        final String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            chain.doFilter(request, response);
            return;
        }

        final String token = authHeader.substring(7);
        String username;
        try {
            username = jwtService.extractUsername(token);
        } catch (Exception e) {
            chain.doFilter(request, response);
            return;
        }

        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            UserDetails user = userDetailsService.loadUserByUsername(username);
            if (jwtService.isTokenValid(token, user.getUsername())) {
                var authToken = new UsernamePasswordAuthenticationToken(user, null, user.getAuthorities());
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }

        chain.doFilter(request, response);
    }
    ```

- `JwtService` (`src/main/java/ma/enset/jwt/security/jwt/JwtService.java`)
  - Construit une clé HMAC à partir du secret `app.jwt.secret`.
  - Génère un token avec :
    - `subject` = username,
    - des `claims` supplémentaires (par ex. les rôles),
    - une date d’émission et une date d’expiration (`app.jwt.expiration-ms`),
    - une signature HS256.
  - Expose :
    - `generateToken(username, claims)` : renvoie une chaîne JWT signée.
    - `extractUsername(token)` : lit le `subject` du token.
    - `isTokenValid(token, username)` : vérifie que le token n’est pas expiré et que le username correspond.
  - Extrait de code :

    ```java
    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.expiration-ms}") long expirationMs
    ) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes());
        this.expirationMs = expirationMs;
    }

    public String generateToken(String username, Map<String, Object> claims) {
        Date now = new Date();
        Date exp = new Date(now.getTime() + expirationMs);
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuedAt(now)
                .setExpiration(exp)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }
    ```

- `MyUserDetailsService` (`src/main/java/ma/enset/jwt/security/MyUserDetailsService.java`)
  - Implémente `UserDetailsService`.
  - Crée deux utilisateurs en mémoire :
    - `user` / mot de passe `password` / rôle `USER`.
    - `admin` / mot de passe `admin123` / rôle `ADMIN`.
  - Délègue la recherche à un `InMemoryUserDetailsManager`.
  - Extrait de code :

    ```java
    public MyUserDetailsService() {
        UserDetails user = User.withUsername("user")
                .password("{noop}password")
                .roles("USER")
                .build();

        UserDetails admin = User.withUsername("admin")
                .password("{noop}admin123")
                .roles("ADMIN")
                .build();

        this.delegate = new InMemoryUserDetailsManager(user, admin);
    }
    ```

- `AuthController` (`src/main/java/ma/enset/jwt/web/AuthController.java`)
  - Endpoint `POST /api/auth/login` :
    - Reçoit un `AuthRequest` contenant `username` et `password`.
    - Authentifie via `AuthenticationManager`.
    - Charge le `UserDetails`.
    - Génère un JWT via `JwtService.generateToken` avec un claim `"roles"` contenant les rôles de l’utilisateur.
    - Retourne `AuthResponse` avec le token.
  - Endpoint `GET /api/hello` :
    - Protégé par Spring Security + JWT.
    - Retourne `{"message": "Bonjour, endpoint protégé OK"}` si le token est valide.
  - Extrait de code :

    ```java
    @PostMapping("/auth/login")
    public AuthResponse login(@RequestBody AuthRequest req) {
        var auth = new UsernamePasswordAuthenticationToken(req.username(), req.password());
        authenticationManager.authenticate(auth);
        UserDetails user = userDetailsService.loadUserByUsername(req.username());
        String roles = user.getAuthorities().stream()
                .map(a -> a.getAuthority())
                .collect(Collectors.joining(","));
        String token = jwtService.generateToken(
                user.getUsername(),
                Map.of("roles", roles)
        );
        return new AuthResponse(token);
    }
    ```

- `AuthRequest` / `AuthResponse` (`src/main/java/ma/enset/jwt/web/dto`)
  - `AuthRequest` : record Java avec `username` et `password` pour le body de la requête de login.
  - `AuthResponse` : record Java avec `token` pour la réponse.
  - Extrait de code :

    ```java
    public record AuthRequest(String username, String password) {
    }

    public record AuthResponse(String token) {
    }
    ```

- `application.properties` (`src/main/resources/application.properties`)
  - `spring.application.name=demo3` : nom de l’application.
  - `server.port=8080` : port HTTP utilisé.
  - `app.jwt.secret` : secret HMAC utilisé pour signer les JWT, lu depuis la variable d’environnement `APP_JWT_SECRET` (fichier `.env`) avec une valeur par défaut pour le développement.
  - `app.jwt.expiration-ms` : durée de validité du token en millisecondes (ici 1h).

## tester

1. Obtenir un token (Authentification) :
   - `POST http://localhost:8080/api/auth/login`
   - Body JSON :
     ```json
     { "username": "user", "password": "password" }
     ```
- Requête de login :

  ![Requête de login](snapshots/login%20request.png)

- Réponse de login (token JWT renvoyé) :

  ![Réponse de login](snapshots/login%20response.png)

2. Appeler un endpoint protégé :
   - `GET http://localhost:8080/api/hello`
   - En-tête : `Authorization: Bearer <votre_token>`
- Requête sans en-tête `Authorization` :

  ![Requête hello sans Auth](snapshots/hello%20request%20no%20Auth.png)

- Réponse 403 (forbidden) :

  ![Réponse 403](snapshots/hello%20response%20403.png)

- Requête avec en-tête `Authorization: Bearer <token>` valide :

  ![Requête hello avec Auth](snapshots/hello%20request%20with%20Auth.png)

- Réponse 200 (succès, message retourné) :

  ![Réponse 200](snapshots/hello%20response%20200.png)



