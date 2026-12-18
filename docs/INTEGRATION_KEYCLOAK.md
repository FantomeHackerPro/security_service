# Guide d'intégration Keycloak — ASPEN

Comment **communiquer avec** le serveur d'identité Keycloak `aspen` depuis :

1. le **service de sécurité** (backend Spring Boot, validation de JWT) ;
2. le **frontend web React** (SPA, parcours OIDC Authorization Code + PKCE).

> Ce guide décrit l'intégration applicative. L'installation et l'exploitation de
> Keycloak sont couvertes par le [README](../README.md) et le
> [PRD d'installation](PRD_ASPEN_Installation_Keycloak_v1_0.md).
>
> Les valeurs de ce document qui ne sont pas fixées par le dépôt sont marquées
> `[HYPOTHÈSE À VALIDER]`. Le PRD d'intégration officiel
> (`docs/prd/PRD_ASPEN_Integration_Keycloak_v1_0.md`) est absent : voir
> `docs/INDEX_EXIGENCES.md` §5.

---

## 1. Vue d'ensemble

Keycloak est un serveur IAM autonome. Il **émet** les jetons (JWT signés) ; le
service de sécurité les **valide** ; le frontend React **orchestre** le parcours
de connexion et transmet le jeton au backend.

```
┌────────────────────┐   (2) Authorization Code + PKCE (S256)
│  Frontend React    │ ──────────────────────────────────────┐
│  (SPA, onglet)     │                                        ▼
│                    │                            ┌───────────────────────┐
│                    │   (3) access_token (JWT)   │  Keycloak — aspen     │
│                    │ ◀────────────────────────  │  /realms/aspen        │
└─────────┬──────────┘                            │  (Authorization Server)│
          │  (4) Authorization: Bearer <JWT>      └───────────┬───────────┘
          ▼                                                    │
┌────────────────────────────┐                                 │ (1) discovery
│ Service de sécurité        │  (5) JWKS (clés publiques)       │     + JWKS
│ (Spring Boot Resource Srv) │ ◀───────────────────────────────┘
│                            │
└─────────┬──────────────────┘
          ▼
     security_db (rôles/permissions métier)
```

Flux détaillé :

1. Le service de sécurité récupère la configuration OIDC et les clés publiques
   (`/realms/aspen/.well-known/openid-configuration` puis
   `/realms/aspen/protocol/openid-connect/certs`).
2. L'utilisateur se connecte dans le navigateur : le frontend redirige vers
   Keycloak (Authorization Code + PKCE `S256`).
3. Keycloak redirige vers le frontend avec un `code`, échangé contre un
   `access_token` (JWT) + `refresh_token`.
4. Le frontend appelle le service de sécurité en envoyant
   `Authorization: Bearer <access_token>`.
5. Le service de sécurité valide la signature du JWT (JWKS), l'émetteur
   (`iss`), l'expiration et l'audience, puis en dérive les autorisations.

URLs locales de référence (profil Compose `local`) :

| Élément | Valeur |
|---|---|
| Realm | `aspen` |
| Base URL Keycloak | `http://localhost:8080` `[HYPOTHÈSE À VALIDER]` (port publié sur `127.0.0.1`) |
| Issuer | `http://localhost:8080/realms/aspen` |
| Discovery | `http://localhost:8080/realms/aspen/.well-known/openid-configuration` |
| JWKS | `http://localhost:8080/realms/aspen/protocol/openid-connect/certs` |
| Frontend (Vite) | `http://localhost:5173` `[HYPOTHÈSE À VALIDER]` |
| Service de sécurité | `http://localhost:8081` `[HYPOTHÈSE À VALIDER]` |

---

## 2. Concepts clés

- **Realm** : espace d'identité isolé. ASPEN utilise le realm `aspen`
  (`keycloak/realm/aspen-realm.json`).
- **Client** : application autorisée à utiliser Keycloak.
  - `frontend-react` — client **public** (SPA, pas de secret) : Authorization
    Code + PKCE.
  - `security-service` — client **bearer-only** (resource server) : n'ouvre
    aucun flux de connexion, sert de **cible d'audience** des access tokens.
- **Rôle realm** : attribué à l'utilisateur, présent dans le claim
  `realm_access.roles` du JWT.
- **Access token** : JWT signé (RS256). Contient `iss`, `sub`, `exp`,
  `aud`, `realm_access`, `preferred_username`, etc.
- **Refresh token** : permet d'obtenir un nouvel access token sans redemander
  les identifiants.
- **PKCE (S256)** : obligatoire pour un client public afin de protéger l'échange
  du `code` (pas de secret côté navigateur).

---

## 3. Partie A — Configuration du realm `aspen`

Les clients et rôles sont déclarés dans
[keycloak/realm/aspen-realm.json](../keycloak/realm/aspen-realm.json) et
importés au démarrage (`--import-realm`). Vérification après démarrage :

```bash
curl -s http://localhost:8080/realms/aspen/.well-known/openid-configuration | head
```

### 3.1 Rôles realm

| Rôle | Usage |
|---|---|
| `aspen_user` | Rôle applicatif de base, attribué par défaut aux nouveaux comptes. |
| `security.role.read` | `[HYPOTHÈSE À VALIDER]` Lecture des rôles du service de sécurité. |
| `security.role.manage` | `[HYPOTHÈSE À VALIDER]` Gestion des rôles du service de sécurité. |
| `security.permission.manage` | `[HYPOTHÈSE À VALIDER]` Gestion des permissions du service de sécurité. |

> Les noms des rôles `security.*` doivent correspondre **exactement** à ceux
> attendus par le service de sécurité (`security_db`). À confirmer avec l'équipe
> backend — `[HYPOTHÈSE À VALIDER]`.

### 3.2 Clients

**`frontend-react`** (public, SPA) :

- `standardFlowEnabled: true`, `implicitFlowEnabled: false`,
  `directAccessGrantsEnabled: false`.
- PKCE obligatoire : `pkce.code.challenge.method: S256`.
- `redirectUris` / `webOrigins` : `http://localhost:5173/*`.
- `post.logout.redirect.uris` : `http://localhost:5173/*`.
- Mapper d'audience `security-service-audience` qui ajoute `security-service`
  dans le claim `aud` de l'access token (indispensable pour que le resource
  server puisse vérifier l'audience).

**`security-service`** (bearer-only, resource server) :

- `bearerOnly: true`, `standardFlowEnabled: false`.
- Aucun flux interactif : ce client sert de cible d'audience.

### 3.3 Créer un utilisateur de test

Dans la console admin (`http://localhost:8080/admin/`, realm `aspen`), ou via
l'Admin REST API :

1. Créer un utilisateur (`Users` → `Add user`), définir un mot de passe
   (`Credentials` → `Set password`, désactiver « Temporary »).
2. Attribuer le rôle `aspen_user` et, si nécessaire, un rôle `security.*`.

Au premier jeton émis, le claim `realm_access.roles` contiendra les rôles
attribués.

---

## 4. Partie B — Intégration du service de sécurité (Spring Boot)

Le service de sécurité agit comme **OAuth2 Resource Server** : il ne gère ni
écran de connexion ni session, il valide le JWT fourni par le frontend.

> Stack visée : Spring Boot 4.x / Java 25, package racine
> `fr.ece.security_service` `[HYPOTHÈSE À VALIDER]`.

### 4.1 Dépendance Maven

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-oauth2-resource-server</artifactId>
</dependency>
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-security</artifactId>
</dependency>
```

### 4.2 Configuration (`application.yml`)

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          # Keycloak : découverte OIDC + JWKS automatiques.
          issuer-uri: ${KEYCLOAK_ISSUER_URI:http://localhost:8080/realms/aspen}
          # Optionnel : restreindre l'audience acceptée.
          audiences:
            - security-service

# URL du frontend autorisée en CORS (appels cross-origin SPA -> API).
aspen:
  security:
    audience: security-service
    cors:
      allowed-origins:
        - http://localhost:5173
```

`issuer-uri` suffit : Spring découvre `jwks_uri` et valide `iss`
automatiquement. Si le service de sécurité tourne **dans un conteneur** et que
Keycloak est sur l'hôte, utilisez l'URL réellement atteignable depuis le
conteneur (attention : le champ `iss` du jeton doit correspondre exactement à
l'`issuer-uri` configuré).

### 4.3 Configuration de la sécurité

```java
package fr.ece.security_service.config;

import java.util.Collection;
import java.util.List;
import java.util.Map;

import org.springframework.boot.autoconfigure.security.oauth2.resource.OAuth2ResourceServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
@EnableMethodSecurity // active @PreAuthorize
public class SecurityConfig {

  @Bean
  SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        // API stateless : pas de session, pas de CSRF (jeton porteur uniquement).
        .csrf(csrf -> csrf.disable())
        .cors(Customizer.withDefaults())
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(auth -> auth
            .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll() // préflight CORS
            .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
            .anyRequest().authenticated())
        // Validation du JWT issu de Keycloak (signature via JWKS, iss, exp, aud).
        .oauth2ResourceServer(oauth2 -> oauth2
            .jwt(jwt -> jwt.jwtAuthenticationConverter(keycloakJwtAuthenticationConverter())));
    return http.build();
  }

  /** Convertit les rôles realm Keycloak (claim realm_access.roles) en autorités Spring. */
  @Bean
  JwtAuthenticationConverter keycloakJwtAuthenticationConverter() {
    JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
    converter.setJwtGrantedAuthoritiesConverter(new KeycloakRealmRoleConverter());
    return converter;
  }

  /** CORS : autorise le frontend React à appeler l'API avec le Bearer token. */
  @Bean
  CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
    config.setAllowedOrigins(List.of("http://localhost:5173"));
    config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
    config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
    config.setAllowCredentials(true);
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/**", config);
    return source;
  }

  /** Mappe le claim realm_access.roles en GrantedAuthority (nom du rôle conservé). */
  static class KeycloakRealmRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {
    @Override
    @SuppressWarnings("unchecked")
    public Collection<GrantedAuthority> convert(Jwt jwt) {
      Map<String, Object> realmAccess = jwt.getClaim("realm_access");
      if (realmAccess == null || realmAccess.get("roles") == null) {
        return List.of();
      }
      List<String> roles = (List<String>) realmAccess.get("roles");
      return roles.stream()
          .map(role -> (GrantedAuthority) new SimpleGrantedAuthority(role))
          .toList();
    }
  }
}
```

> Avec ce convertisseur, le rôle `security.role.read` devient l'autorité
> `security.role.read` (sans préfixe `ROLE_`). Si vous préférez le préfixe
> Spring classique, remplacez par `new SimpleGrantedAuthority("ROLE_" + role)`
> et adaptez les `@PreAuthorize`.
>
> Pour lire aussi les **rôles client** (`resource_access.<client>.roles`),
> étendez `convert()` pour parcourir ce claim en plus de `realm_access`.

### 4.4 Sécuriser les endpoints

```java
package fr.ece.security_service.web;

import java.util.List;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/security")
public class RoleController {

  /** Tout utilisateur authentifié (JWT valide). */
  @GetMapping("/me")
  public String me(@AuthenticationPrincipal Jwt jwt) {
    // L'identité provient du JWT, jamais d'un paramètre client.
    return "subject=" + jwt.getSubject()
        + ", username=" + jwt.getClaimAsString("preferred_username");
  }

  /** Réservé au rôle realm security.role.read. */
  @GetMapping("/roles")
  @PreAuthorize("hasAuthority('security.role.read')")
  public List<String> listRoles() {
    return List.of(); // remplacer par l'accès à security_db
  }

  /** Réservé au rôle realm security.role.manage. */
  @PreAuthorize("hasAuthority('security.role.manage')")
  public void manageRole() { /* ... */ }
}
```

### 4.5 Vérification rapide

```bash
# 1. Obtenir un access token (flux password uniquement en DEV, si activé).
curl -s -X POST \
  http://localhost:8080/realms/aspen/protocol/openid-connect/token \
  -d "client_id=frontend-react" \
  -d "grant_type=password" \
  -d "username=<utilisateur>" \
  -d "password=<mot_de_passe>" \
  -d "scope=openid"

# 2. Appeler l'API avec le jeton.
curl -s http://localhost:8081/api/security/me \
  -H "Authorization: Bearer <access_token>"
```

> `grant_type=password` (Direct Access Grants) doit être **désactivé en
> production** ; il n'est mentionné ici que pour tester l'API en local.

---

## 5. Partie C — Intégration du frontend React

Bibliothèque recommandée : **`react-oidc-context`** adossée à
**`oidc-client-ts`** (OIDC standard, Authorization Code + PKCE `S256`).

### 5.1 Dépendances

```bash
npm install react-oidc-context oidc-client-ts
```

### 5.2 Variables d'environnement (`.env`)

```bash
VITE_KEYCLOAK_AUTHORITY=http://localhost:8080/realms/aspen
VITE_KEYCLOAK_CLIENT_ID=frontend-react
VITE_API_BASE_URL=http://localhost:8081
```

> Les variables `VITE_*` sont **embarquées dans le bundle** : n'y mettre aucun
> secret. Un client public SPA n'en a pas besoin.

### 5.3 Configuration OIDC et provider

```tsx
// src/auth/oidc-config.ts
import { WebStorageStateStore } from "oidc-client-ts";
import type { AuthProviderProps } from "react-oidc-context";

export const oidcConfig: AuthProviderProps = {
  authority: import.meta.env.VITE_KEYCLOAK_AUTHORITY,
  client_id: import.meta.env.VITE_KEYCLOAK_CLIENT_ID,
  redirect_uri: `${window.location.origin}/callback`,
  post_logout_redirect_uri: window.location.origin,
  response_type: "code",        // Authorization Code + PKCE (automatique côté oidc-client-ts)
  scope: "openid profile email",
  // Jeton d'accès conservé en sessionStorage (pas de secret ; évite la persistance longue).
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  // Renouvellement automatique via refresh token / iframe silencieuse.
  automaticSilentRenew: true,
};
```

```tsx
// src/main.tsx
import React from "react";
import ReactDOM from "react-dom/client";
import { AuthProvider } from "react-oidc-context";
import { oidcConfig } from "./auth/oidc-config";
import App from "./App";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <AuthProvider {...oidcConfig}>
      <App />
    </AuthProvider>
  </React.StrictMode>
);
```

### 5.4 Route protégée et bouton de connexion / déconnexion

```tsx
// src/components/LoginButton.tsx
import { useAuth } from "react-oidc-context";

export function LoginButton() {
  const auth = useAuth();

  if (auth.isLoading) return <p>Chargement…</p>;
  if (auth.error) return <p>Erreur : {auth.error.message}</p>;

  if (auth.isAuthenticated) {
    return (
      <div>
        <span>Bonjour {auth.user?.profile.preferred_username}</span>
        <button onClick={() => auth.signoutRedirect()}>Se déconnecter</button>
      </div>
    );
  }
  return <button onClick={() => void auth.signinRedirect()}>Se connecter</button>;
}
```

```tsx
// src/components/ProtectedRoute.tsx
import type { PropsWithChildren } from "react";
import { useAuth } from "react-oidc-context";

export function ProtectedRoute({ children }: PropsWithChildren) {
  const auth = useAuth();

  if (auth.isLoading) return <p>Vérification de la session…</p>;
  if (!auth.isAuthenticated) {
    return (
      <div>
        <p>Authentification requise.</p>
        <button onClick={() => void auth.signinRedirect()}>Se connecter</button>
      </div>
    );
  }
  return <>{children}</>;
}
```

```tsx
// src/callback.tsx — page de retour Keycloak (/callback)
import { useAuth } from "react-oidc-context";
import { useEffect } from "react";

export function Callback() {
  const auth = useAuth();
  useEffect(() => {
    // react-oidc-context traite le code automatiquement ; on nettoie l'URL.
    if (!auth.isLoading && auth.isAuthenticated) {
      window.history.replaceState({}, document.title, "/");
    }
  }, [auth.isLoading, auth.isAuthenticated]);
  return <p>Traitement de la connexion…</p>;
}
```

### 5.5 Appeler le service de sécurité

```ts
// src/api/security-service.ts
import { User } from "oidc-client-ts";

const API_BASE = import.meta.env.VITE_API_BASE_URL;

export async function fetchMyIdentity(user: User | null | undefined) {
  const token = user?.access_token; // JWT issu de Keycloak
  const response = await fetch(`${API_BASE}/api/security/me`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.text();
}
```

```tsx
// Utilisation dans un composant protégé
import { useAuth } from "react-oidc-context";
import { fetchMyIdentity } from "../api/security-service";

export function ProfilePage() {
  const auth = useAuth();

  return (
    <button
      onClick={async () => {
        const identity = await fetchMyIdentity(auth.user);
        console.log(identity);
      }}
    >
      Appeler le service de sécurité
    </button>
  );
}
```

> Le backend renvoie `401` si le jeton est absent/expiré : interceptez ce code
> pour déclencher `auth.signinRedirect()` (ou `auth.signinSilent()`).

---

## 6. Checklist d'intégration

- [ ] Realm `aspen` accessible : discovery HTTP 200.
- [ ] Client `frontend-react` : public, PKCE `S256`, redirect URIs et web
      origins = origine du frontend.
- [ ] Client `security-service` : bearer-only, présent dans l'audience de
      l'access token (mapper `security-service-audience`).
- [ ] Rôles realm créés et attribués aux utilisateurs de test.
- [ ] Backend : `issuer-uri` configuré, JWT validé, autorités dérivées des
      rôles, CORS autorisant l'origine du frontend.
- [ ] Frontend : `AuthProvider` configuré, routes `/callback` et protégées,
      `Authorization: Bearer` sur les appels API.
- [ ] Déconnexion : `post_logout_redirect_uri` déclaré côté client Keycloak.

---

## 7. Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| `401` côté backend | Jeton absent/expiré, ou `iss` non conforme | Vérifier l'en-tête `Authorization` et que `issuer-uri` == claim `iss`. |
| `401` malgré un jeton valide | Audience non reconnue | Vérifier le mapper d'audience `security-service` et `spring.security.oauth2.resourceserver.jwt.audiences`. |
| `403` sur un endpoint | Rôle manquant | Attribuer le rôle `security.*` requis à l'utilisateur dans Keycloak. |
| Erreur CORS dans le navigateur | Origine non autorisée | Ajouter l'origine du frontend dans `webOrigins` (Keycloak) **et** dans le CORS Spring. |
| `invalid_redirect_uri` | URI non déclarée | Ajouter l'URI exacte dans `redirectUris` du client `frontend-react`. |
| Boucle de connexion | `redirect_uri` / `/callback` mal configuré | Aligner `redirect_uri` (frontend) et `redirectUris` (Keycloak). |
| JWT non signable / clé inconnue | JWKS non récupéré | Vérifier que le backend peut joindre `.../protocol/openid-connect/certs`. |

---

## 8. Hypothèses à valider et références

Hypothèses `[HYPOTHÈSE À VALIDER]` :

- Port/nom d'hôte du frontend (`5173`), du service de sécurité (`8081`) et
  l'`issuer` exact par environnement.
- Noms exacts des rôles `security.*` (à aligner avec `security_db`).
- Stack du service de sécurité (Spring Boot 4.x / Java 25, package
  `fr.ece.security_service`).

Références :

- [README — installation et exploitation](../README.md)
- [PRD installation Keycloak](PRD_ASPEN_Installation_Keycloak_v1_0.md)
- [Index des exigences](INDEX_EXIGENCES.md) (§5 : exigences d'intégration
  `BLOCKED` faute de PRD d'intégration)
- [Realm déclaratif `aspen`](../keycloak/realm/aspen-realm.json)
