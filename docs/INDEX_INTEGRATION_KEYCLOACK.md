# INDEX — Intégration Keycloak au backend ASPEN (PRD v1.0)

> Document d'indexation de l'ÉTAPE 0 du prompt `PROMPT_INTEGRATION_KEY_CLOACK.md`.
> Sources de vérité : `docs/PRD_ASPEN_Integration_Keycloak_Backend_v1_0.md` (PRD, prime sur le fonctionnel)
> et `docs/Best practices developpment.md` (guide, prime sur la technique).
> Document vivant : la matrice de traçabilité (§3) est complétée au fil du code.
> Dernière mise à jour : 2026-12-09 — **module « contrat JWT commun » + transversal logging livré
> côté Security Service** (KCB-001/002/003/004/011/012/013 couverts et testés ; KCB-009/010/014
> vérifiés existants ; logs JSON Logstash avec `correlationId` MDC). `mvnw clean verify` vert :
> 180 tests, 0 échec, Spotless OK.

---

## 1. Exigences KCB-001 à KCB-014

| ID | Exigence (PRD §8) | Service(s) | Module cible | Critère d'acceptation (PRD §10) | Test prévu |
|---|---|---|---|---|---|
| KCB-001 | Validation locale des access tokens Keycloak par les 3 microservices | Identity, Security, Project Mgmt | `jwt` / `security` (contrat commun) | Les 3 APIs acceptent un JWT valide du realm aspen | Test d'intégration par service : JWT valide accepté |
| KCB-002 | Signature vérifiée via JWKS | Identity, Security, Project Mgmt | `jwt` (JWKS cache) | Cache et rotation JWKS testés | Signature invalide rejetée ; rotation JWKS simulée |
| KCB-003 | Vérification issuer, audience, expiration | Identity, Security, Project Mgmt | `jwt` | Rejet token expiré / mauvaise audience | Cas : mauvais issuer, mauvaise audience, expiré |
| KCB-004 | Mapping commun et documenté des claims d'identité | Les 3 | `jwt` (`ClaimMapping`) | — (documenté dans README/INDEX) | Extraction `sub`/claims conforme au mapping |
| KCB-005 | Client technique dédié pour Admin REST API (Identity) | Identity | `keycloak-admin` | Identity n'effectue que les opérations Admin REST autorisées | Client Credentials → token limité au scope autorisé |
| KCB-006 | Authentification du client technique via Client Credentials | Identity | `keycloak-admin` | — | Obtention de token technique ; rejet si config absente |
| KCB-007 | Privilèges Admin REST au moindre privilège | Identity | `keycloak-admin` (rôles client configurables) | — | Rôles/scopes déclarés en config, documentés |
| KCB-008 | Opérations d'administration auditées et idempotentes | Identity | `keycloak-admin` (+ audit existant Identity) | — | Audit sans secret/token ; rejeu idempotent sans double effet |
| KCB-009 | Blocage des comptes ASPEN non actifs côté backend | Identity (et contexte pour Security / Project Mgmt) | `account` / claim `account_status` | Un compte ASPEN non actif ne peut accéder aux opérations protégées | Compte non actif → refus ; statut indisponible → fail closed |
| KCB-010 | Aucun accès SQL à PostgreSQL Keycloak | Les 3 | — (garde-fou transversal) | Aucun microservice ne se connecte à la base Keycloak | Revue config : aucune datasource Keycloak ; test d'absence |
| KCB-011 | Tokens Google non acceptés comme access tokens ASPEN | Les 3 | `jwt` (issuer strict) | — | Token Google (mauvais issuer/audience) → 401 |
| KCB-012 | Erreurs JWT/JWKS traitées de manière sûre | Les 3 | `jwt` (handlers 401/403) | Token non vérifiable rejeté | JWKS indisponible → rejet sûr ; 401 uniforme sans détail interne |
| KCB-013 | Aucun secret ou token complet dans les logs | Les 3 | `logging` (transversal) | Aucun secret/token complet dans les logs | Test : header Authorization / token absent des logs |
| KCB-014 | Fail closed si décision Security indisponible ou non fiable | Security (et consommateurs : Project Mgmt) | `decision` (existant) + appelant Project Mgmt | Security reste l'autorité des décisions d'autorisation métier | Security down → DENY/refus, jamais ALLOW ; timeout borné |

**Priorités** : Must sur les 14 exigences. Répartition PRD : Identity porte KCB-005/006/007/008/009 ; Security porte KCB-014 (autorité) ; Project Management consomme les décisions Security (ALLOW/DENY) et ne se fie jamais au seul JWT valide.

---

## 2. Guide des bonnes pratiques → règles actionnables par module

| § Guide | Règle actionnable | Modules contraints |
|---|---|---|
| 1. Architecture | Un package par module (`entities/`, `repository/`, `dtos/`, `mapper/`, `service/` interface + impl, `controller/`, `configs/` communs) ; flux Controller → Service → Provider → Repository ; DTO `record`, jamais d'entité exposée ; injection par constructeur | Tous |
| 2. API REST | `/api/v1/...`, ressources au pluriel, verbes HTTP corrects, codes de statut cohérents (400/401/403/404/409), pagination/tri/filtrage bornés, erreurs JSON uniformes, idempotence (PUT/DELETE rejouables, clé d'idempotence POST sensibles), OpenAPI tenu à jour | Tous |
| 3. Validation/erreurs | Bean Validation en bordure (`@Valid` partout), `@RestControllerAdvice` centralisé, exceptions métier explicites, aucun détail interne (stack trace, SQL) dans les réponses, échouer vite | Tous |
| 4. Sécurité | OAuth2/OIDC/JWT via Spring Security Resource Server (jamais de crypto maison) ; moindre privilège + `@PreAuthorize` côté serveur ; JWT à durée courte, algorithme imposé, pas de donnée sensible dans le payload ; secrets par variables d'environnement / gestionnaire de secrets ; HTTPS + en-têtes + CORS restreint ; rate limiting sur auth ; audit des dépendances (OWASP) | `jwt`, `keycloak-admin`, `security` ; transversal |
| 5. Persistance | Flyway (une migration par évolution), transactions courtes au niveau service, pas de N+1 (`JOIN FETCH`), index sur filtres/jointures/tri, pool HikariCP dimensionné, contraintes d'intégrité en base, soft delete + audit qui/quand, `@Version` (409), sauvegardes testées | Identity (compte ASPEN), Security (existant) |
| 6. Qualité | Nommage clair, SOLID/DRY/KISS, pas de sur-ingénierie, injection par constructeur, immutabilité (`record`), pas de logique métier dans contrôleurs/entités, `null` géré (`Optional`, validations), analyse statique (Checkstyle/SonarQube/Spotless), revue par PR, Conventional Commits | Tous |
| 7. Tests | Pyramide : beaucoup d'unitaires (JUnit 5 + Mockito), intégration avec Testcontainers (pas de base mémoire), tests de contrat (MockMvc/RestAssured/Spring Cloud Contract), tests déterministes (pas d'horloge/réseau), couverture = indicateur, **un test par bug corrigé** | Tous — voir §TESTS du prompt |
| 8. Performance | Mesurer avant d'optimiser ; cache (Caffeine/Redis) avec TTL et invalidation ; pagination et requêtes ciblées ; asynchrone pour tâches longues ; services stateless ; **timeouts, retries avec backoff, circuit breaker (Resilience4j) sur tout appel externe (Keycloak, Security)** ; compression/ETag ; tests de charge avant pics | `keycloak-admin`, client Security (Project Mgmt), `jwt` (cache JWKS) |
| 9. Observabilité | Logs structurés JSON + correlation ID propagé ; **jamais de secret/token/donnée personnelle dans les logs** ; métriques Actuator/Micrometer (p95/p99, taux d'erreur) ; health liveness/readiness ; alertes sur symptômes | Transversal + `jwt` |
| 10. Configuration | 12 facteurs : même artefact, config externalisée ; profils par environnement (dev/test/staging/prod) avec parité ; défauts sûrs ; **validation de la config au démarrage (échec rapide si variable obligatoire absente)** ; feature flags | `jwt`, `keycloak-admin`, tous les `application*.yml` |
| 11. CI/CD | CI à chaque commit (compile, tests, analyse statique, scan sécu) ; artefact immuable ; conteneur minimal non-root ; déploiements progressifs ; IaC ; branches courtes, commits atomiques Conventional Commits | Build/infra de chaque service |
| 12. Documentation | README à jour (objectif, prérequis, lancement, variables, tests) ; doc d'architecture + ADR ; API documentée OpenAPI avec exemples ; commentaires = le pourquoi ; runbooks | Transversal — `README.md`, `docs/RUNBOOK.md`, `docs/GUIDE_INTEGRATION.md` |
| 13. Checklist prod | Erreurs uniformes ; auth/authz sur chaque endpoint ; aucun secret dans code/Git ; migrations testées ; pas de N+1 ; tests verts en CI ; logs/métriques/health ; timeouts sur dépendances ; sauvegarde/restauration ; doc + rollback | Revue de fin de chaque module (cf. prompt « FIN DE MODULE ») |
| 14. Pour aller plus loin | OWASP Top 10/ASVS, Twelve-Factor, Clean Architecture, docs Spring Boot, Google SRE | Référence |

---

## 3. Matrice de traçabilité KCB → bonne pratique → classes/fichiers

> À compléter au fil du code (étape 2). Statut : `⬜ à faire` / `🟡 en cours` / `✅ livré`.

| KCB | Bonne(s) pratique(s) | Classes / fichiers | Statut |
|---|---|---|---|
| KCB-001 | §4 (Resource Server), §10 (config profils) | `configs/security/SecurityConfig`, `JwtConfig`, `JwtProperties` | ✅ `JwtBearerIntegrationTest.validJwtIsAuthenticated` |
| KCB-002 | §4 (JWT), §8 (cache JWKS) | `JwtConfig` (`NimbusJwtDecoder.withJwkSetUri`, cache JOSE) | ✅ `JwtDecoderTest.cachesJwksAcrossDecodes`, `acceptsTokenSignedByRotatedKey` |
| KCB-003 | §4, §10 | `JwtConfig` (`JwtTimestampValidator` + clock skew, validateur `iss` strict, validateur `aud` tolérant String/List) ; **fail-fast** si `issuer-uri` ou `audiences` vide | ✅ `JwtDecoderTest` (issuer/audience/expiré), `failsFastWhen*` |
| KCB-004 | §12 (doc), §2 | `configs/security/JwtClaimMapping` (+ `JwtClaimMappingTest`) ; section « Contrat JWT » de `docs/GUIDE_INTEGRATION.md` | ✅ |
| KCB-005 | §4 (least privilege), §10 | `keycloak-admin/KeycloakAdminClient`, `KeycloakAdminProperties` — **dépôt Identity, hors périmètre ici** | ⬜ hors dépôt |
| KCB-006 | §4 | `KeycloakAdminTokenProvider` — **dépôt Identity** | ⬜ hors dépôt |
| KCB-007 | §4 | Rôles client Keycloak — **dépôt Identity / config realm** | ⬜ hors dépôt |
| KCB-008 | §2 (idempotence), §5 (audit), §9 | `KeycloakAdminService` — **dépôt Identity** | ⬜ hors dépôt |
| KCB-009 | §4 (authz), §3 | `AuthorizationDecisionServiceProvider` (`account_status` + `AccountStatusVerifier` fail-closed sur HIGH/CRITICAL) | ✅ existant, tests `AuthorizationDecisionServiceProviderTest` |
| KCB-010 | §4, §1 | Aucune datasource Keycloak dans `application*.yaml` ; aucun repository vers `keycloak_db` | ✅ garde-fou vérifié (revue config) |
| KCB-011 | §4 (issuer strict) | `JwtConfig.issuerValidator` (iss exact obligatoire) | ✅ `JwtDecoderTest.rejectsForeignIssuerTokenLikeGoogle`, `JwtBearerIntegrationTest.googleIssuerTokenReturns401` |
| KCB-012 | §3 (erreurs sûres) | `RestAuthenticationEntryPoint` (401 uniforme) ; rejet sûr JWKS indisponible (JwtException → 401) | ✅ `JwtDecoderTest.rejectsTokenWhenJwksUnavailable`, `JwtBearerIntegrationTest` |
| KCB-013 | §9 | `CorrelationIdFilter` + pattern de log ; aucun log de token | ✅ `JwtLoggingTest.bearerTokenIsNotWrittenToLogs` |
| KCB-014 | §8 (Resilience4j), §4 (fail closed) | `AuthorizationDecisionServiceProvider` : `ACCOUNT_STATUS_UNAVAILABLE`/`INCOHERENT_SCOPE`/`UNKNOWN_ACTION` → DENY ; client HTTP côté appelants (PM) hors dépôt | ✅ côté Security (autorité) ; ⬜ appelant PM |

---

## 4. Points ouverts du PRD (§12) — hypothèses par défaut `[À VALIDER]`

> Chaque valeur est **configurable** (`application.yml` / variable d'environnement), jamais en dur.
> Une hypothèse `[À VALIDER]` doit être confirmée ou corrigée avant mise en production.

| # | Point ouvert (PRD §12) | Hypothèse par défaut `[À VALIDER]` | Configuration proposée |
|---|---|---|---|
| PO-1 | Audiences exactes des 3 API | **Retenu pour Security** : `security-service` (aligné sur `OPEN-SEC-07` ACTE) ; configurable `security.jwt.audiences` / `SECURITY_JWT_AUDIENCES`, **obligatoire** au démarrage (KCB-003) | `security.jwt.audiences` |
| PO-2 | Mapping final des claims (`sub`, `email`, `username`, rôles/scopes) et identifiant ASPEN de référence | **Implémenté** (`JwtClaimMapping`) : `sub` = actorId ; `azp` (repli `client_id`) = service appelant ; `account_status` ; `email` ; `preferred_username` ; `realm_access.roles` = rôles techniques realm. Noms `azp`/`account_status` paramétrables (`security.decision.*`) | `JwtClaimMapping` + `security.decision.*` |
| PO-3 | Rôles Admin REST nécessaires au client Identity | Rôle client dédié `aspen-identity-admin` avec uniquement : lecture/écriture utilisateurs du realm `aspen` (gestion des comptes ASPEN), **sans** gestion des rôles realm ni des clients | Documenté dans `docs/GUIDE_INTEGRATION.md` ; `keycloak.admin.client-roles` |
| PO-4 | Politique de cache JWKS et tolérance à l'indisponibilité | Cache JWKS avec TTL `[À VALIDER: 5 min]` + tolérance : clés en cache réutilisées si JWKS injoignable `[À VALIDER: jusqu'à 24 h]` ; au-delà → rejet (fail closed) | `security.jwt.jwks-cache-ttl`, `security.jwt.jwks-stale-tolerance` |
| PO-5 | Contrôle du statut ASPEN sur endpoints/opérations protégées | Claim `account_status` dans le JWT vérifié à chaque requête + vérification Identity synchrone bornée pour actions critiques (timeout court, fail closed) | `security.account.status-claim`, `security.account.identity-check.{enabled,timeout}` |
| PO-6 | Durées access/refresh token et révocation | Access token court `[À VALIDER: 5 min côté Keycloak]` ; révocation via `account_status` ; **clock skew implémenté** : défaut `PT30S`, configurable `security.jwt.clock-skew` / `SECURITY_JWT_CLOCK_SKEW` | `security.jwt.clock-skew` |
| PO-7 | Réception/sécurisation des événements Keycloak (suivi sessions) | Hors MVP backend : endpoint webhook Keycloak → Identity, authentifié par secret partagé, journalisé ; **reporté** `[À VALIDER]` | `keycloak.events.{enabled,shared-secret}` (désactivé par défaut) |

---

## 5. Garde-fous hors périmètre (PRD §4)

À respecter dans **tous** les modules, sans exception :

- ❌ **Pas de mot de passe stocké** : aucun microservice ne stocke de mot de passe utilisateur (ni en clair ni chiffré) — Keycloak seul authentifie.
- ❌ **Pas de token Google accepté** : les tokens Google (ou tout issuer/audience étranger au realm `aspen`) sont rejetés 401 — KCB-011.
- ❌ **Pas d'accès SQL à la base Keycloak** : PostgreSQL Keycloak est isolée, réservée à Keycloak ; aucun datasource, repository ou connexion vers elle (KCB-010).
- ❌ Gestion des permissions métier détaillées **par Keycloak** : rôles/scopes techniques Keycloak ≠ permissions métier ASPEN (autorité = Security Service).
- ❌ Utilisation des tokens Google pour accéder aux services ASPEN.
- ❌ Serveur d'authentification ASPEN maison : pas de génération/validation de JWT maison, pas de jjwt (conforme `DEC-ARB-01`).

Toute idée hors périmètre → section « Suggestions » du récapitulatif de fin de module, jamais implémentée sans décision.

---

## 6. Conflits et points d'attention relevés à l'indexation

1. **`INDEX.md` existant ≠ ce document** : `docs/INDEX.md` couvre le PRD Security Service (`SEC-*`). Ce fichier couvre le PRD Intégration Keycloak (`KCB-*`). En cas de divergence de format, ce document reste la référence pour KCB ; `INDEX.md` reste la référence pour SEC. À fusionner ou non : **décision attendue**.
2. **Multi-dépôts** : le PRD couvre Identity, Security **et** Project Management. Ce dépôt (`securirty-service`) est le **Security Service**. L'implémentation des modules Identity / Project Management suppose l'accès à leurs dépôts respectifs — **décision attendue** sur l'ordre et le lieu d'implémentation.
3. **Claim `azp` vs `client_id`** : le Security Service utilise `azp` par défaut (`security.decision.client-service-claim`). Le mapping KCB-004 devra rester cohérent avec cette convention existante.
4. **Fail closed Security (KCB-014)** existe déjà en grande partie (`FailClosedAccountStatusVerifier`, décisions DENY sur indisponibilité). Le travail côté Project Management (client HTTP + Resilience4j) reste à faire dans son dépôt.

*Fin de l'ÉTAPE 0 — en attente du « GO » pour l'ÉTAPE 1 (plan par module).*
