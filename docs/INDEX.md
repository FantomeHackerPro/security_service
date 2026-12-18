# INDEX.md — Hierarchie documentaire, regles `R#` et tracabilite

> Document vivant, tenu a jour a chaque increment. Derniere mise a jour : 2026-12-18 (S0, S1, S2, S3, S4, S5, S6, S7, S8 realises ; module « contrat JWT Keycloak » KCB realise — tracabilite dans `INDEX_INTEGRATION_KEYCLOACK.md` ; S9 `SEC-S01` sessions Keycloak realise ; S10 `SEC-C01` indicateurs agreges realises ; S11 `SEC-C02` federation des signaux existants et notifications en memoire realisees).

## 1. Hierarchie d'autorite documentaire

En cas de conflit **non arbitre**, appliquer cet ordre puis consigner le conflit dans `DECISIONS.md` : on ne tranche pas seul.

1. `PRD_ASPEN_Security_Service_v1_0.md` — **quoi** construire (fonctionnel, donnees, API, perimetre, exigences `SEC-F-*`, `SEC-NF-*`, `AT-SEC-*`, `OPEN-SEC-*`).
2. `DOCUMENTATION_architecture_spring_boot.md` — **comment** organiser le code (packages, couches, dependances, nommage).
3. `Best practices developpment.md` — bonnes pratiques transverses (API, erreurs, persistance, tests, observabilite, config, CI/CD).
4. `DOCUMENTATION_securite_spring_boot.md` — **partie generique uniquement** (cf. `DEC-ARB-01`) : le reste (jjwt, refresh token, `enum Role`, `/api/auth/*`) est **exclu**.
5. `contrats/security-service.md` (Identity Service) — **absent du depot** ; requis pour `DEC-ALIGN-01`, `SEC-F-022`, `AT-SEC-009` (voir `DECISIONS.md`).

Documents de gouvernance produits par ce depot : `docs/AGENTS.md` (regles non negociables), `docs/INDEX.md` (ce fichier), `docs/DECISIONS.md` (journal ACTE / PROPOSITION).

## 2. Etat reel du depot (mis a jour 2026-12-18 apres S11)

| Element | Etat | Commentaire |
|---|---|---|
| `pom.xml` | Boot **4.2.0**, Java **25**, groupId `com.aspen`, artifactId `security-service`, `0.1.0-SNAPSHOT` | MapStruct/Lombok/Testcontainers/Spotless/JaCoCo presents. Ajouts S0 : `spring-boot-starter-webmvc-test`, `spring-security-test`, version explicite `google-java-format` **1.27.0** (le defaut de Spotless 2.44.5 est incompatible JDK 25). Ajout S1 : module Boot 4 **`spring-boot-flyway`** (l'auto-configuration Flyway n'est plus portee par `spring-boot-autoconfigure` en Boot 4) + `flyway-core`, `flyway-database-postgresql`. |
| `src/main/java/fr/ece/security_service/Application.java` | `@SpringBootApplication` | package `fr.ece.security_service` conserve (option 1 de `DEC-ARB-04`, contradiction C1 **resolue** le 2026-12-08). |
| `src/main/java/.../configs/` | S0 + S1 + S2 + S4 + S5 | S0 : `CorrelationIdFilter`, `ApiErrorResponse`, `GlobalExceptionHandler`, `CorsProperties`, `OpenApiConfig`. S1 : `AuditConfig` + `AuditRetentionProperties` ; `GlobalExceptionHandler` etendu (`HandlerMethodValidationException` → 400 `VALIDATION_ERROR`). S2 : `ResourceNotFoundException` (404), `DuplicateResourceException` (409) ; `GlobalExceptionHandler` etendu (`ResourceNotFound` 404, `Duplicate`/`DataIntegrityViolation`/`ObjectOptimisticLockingFailure` 409, `MethodArgumentTypeMismatch` 400). S4 : `InvalidRequestException` (400). S5 : `DecisionProperties` (`security.decision.{client-service-claim,account-status-claim}`) enregistre par `SecurityConfig` via `@EnableConfigurationProperties`. |
| `src/main/java/.../configs/security/` | Pose S0, etendu KCB | `SecurityConfig`, `JwtConfig` + `JwtProperties` (+ `permissionsClaim`), `JwtPermissionsAuthoritiesConverter` (claim `permissions` → autorites, roles realm non convertis), `JwtClaimMapping` (mapping commun KCB-004), `RestAuthenticationEntryPoint`, `RestAccessDeniedHandler`, `SecurityErrorResponseWriter`. KCB : issuer/audiences obligatoires (fail-fast), `clock-skew` configurable, validateur `aud` tolerant String/List. |
| `src/main/java/.../enums/` | Pose S1, etendu S5, etendu S8 | `Decision` (ALLOW/DENY), `ScopeType` (PLATFORM/ORGANIZATION/PROJECT + `fromLabel`). S5 : `DecisionReasonCode` (`ALLOWED`, `MISSING_PERMISSION`, `UNKNOWN_ACTION`, `INCOHERENT_SCOPE`, `ACCOUNT_INACTIVE`, `ACCOUNT_STATUS_UNAVAILABLE`). S8 : `DecisionReasonCode` etendu de `POLICY_DENIED` (deny-overrides politique, `DEC-S8-02`). |
| `src/main/java/.../audit/` | **Livre S1**, etendu S10 | `entities/` (`SecurityChangeAudit`, `AuthorizationDecisionAudit`, enums `ChangeType`, `AuditTargetType`), `repository/`, `dtos/{request,response}/`, `mapper/`, `services/` (`AuditService`), `services/providers/` (`AuditServiceProvider`, `AuditSanitizer`), `controllers/api/` (`AuditRestController`). **S10** : `AuthorizationDecisionAuditRepository.countByDecision` + `AuditService.countDecisions(Decision)` (comptage ALLOW/DENY expose aux indicateurs, sans lire les lignes). **S11** : federation des signaux existants — enum `SecuritySignalType` (`ACCESS_CHANGE`/`AUTHORIZATION_DECISION`), `dtos/response/SecuritySignalResponse` (vue unifiee expurgee), `AuditService.findSignals(page,size)` (fusion triee par date decroissante des changements et decisions, paginee bornee), `controllers/api/SecuritySignalRestController` (`GET /api/v1/security/signals`, `security.audit.read`), et publication en memoire `events/SecuritySignalPublishedEvent` depuis `recordChange`/`recordDecision` (hook de notification, sans broker). |
| `src/main/java/.../permission/` | **Livre S2** | `entities/` (`Permission`, enums `PermissionCriticality`, `PermissionState`), `repository/` (`PermissionRepository`), `dtos/{request,response}/`, `mapper/` (`PermissionMapper`), `services/` (`PermissionService`), `services/providers/` (`PermissionServiceProvider`), `controllers/api/` (`PermissionRestController` `POST/GET/PUT /api/v1/permissions`, `POST /{id}/state`). DTO partage `common/dtos/response/PagedResponse`. |
| `src/main/java/.../role/` | **Livre S3** | `entities/` (`Role`, `RolePermission`, enum `RoleState`), `repository/` (`RoleRepository`, `RolePermissionRepository`), `dtos/{request,response}/`, `mapper/` (`RoleMapper`), `services/` (`RoleService`), `services/providers/` (`RoleServiceProvider`), `controllers/api/` (`RoleRestController` `POST/GET/PUT /api/v1/roles`, `POST /{id}/state`, `GET/POST/DELETE /{id}/permissions`). Associe roles ↔ permissions par code (`PermissionService.findByCode`) ; idempotence R14 (affectation/revocation) ; pas de colonne de portee (OPEN-SEC-05 differe). |
| `src/main/java/.../assignment/` | **Livre S4** | `entities/` (`SubjectRoleAssignment`, enum `AssignmentState`), `repository/` (`SubjectRoleAssignmentRepository`), `dtos/{request,response}/`, `mapper/` (`AssignmentMapper`), `services/` (`AssignmentService`), `services/providers/` (`AssignmentServiceProvider`), `controllers/api/` (`AssignmentRestController` `POST/GET /api/v1/assignments`, `GET /effective-rights`, `GET /{id}`, `POST /{id}/state`). Portee unique (`scope_id` nul si PLATFORM) ; idempotence R14 sur (acteur, role, portee) ; anti-escalade SEC-F-016 + protection Owner SEC-F-010 (regle de sous-ensemble) ; droits effectifs = portees PLATFORM + portee strictement identique (`OPEN-SEC-05` option 1) ; prolonge `RoleService` (`findByCode`, `findAllByIds`, `findPermissionCodesByRoleIds`) par son interface (R5). |
| `src/main/java/.../decision/` | **Livre S5**, branche S8 | `dtos/{request,response}/` (`AuthorizationDecisionRequest`, `AuthorizationDecisionResponse`), `services/` (`AuthorizationDecisionService`), `services/providers/` (`AuthorizationDecisionServiceProvider`), `controllers/api/` (`AuthorizationDecisionRestController` `POST /api/v1/authorization/decisions`). Evaluation deterministe et fail-closed (`R16`/`R17`) ; `action` resolue via `PermissionService.findByCode` ; incoherence de portee → `INCOHERENT_SCOPE` ; attestation du compte a deux niveaux (claim `account_status` + controle Identity pour les actions `HIGH`/`CRITICAL`, `OPEN-SEC-03`) ; journalisation de chaque decision via `AuditService.recordDecision` (`SEC-F-015`). Ne touche ni au repository d'un autre module (R5 : `AssignmentService`/`PermissionService`/`AuditService`). **S8** : appelle `PolicyEvaluationService.evaluate` (SPI du module `policy`) ; si un droit RBAC accorde est restreint par une politique `DENY` correspondante → `DENY` + `reasonCode = POLICY_DENIED` ; `policyVersion` est desormais alimente (fini le `null` en dur) sur tous les chemins de decision. |
| `src/main/java/.../context/` | **Livre SEC-M03** | `dtos/response/AuthenticatedContextResponse` (`subject`, `issuer`, `authorities`), `services/AuthenticatedContextService` (interface), `services/providers/AuthenticatedContextServiceProvider` (normalise les autorites : non vides, distinctes, triees), `controllers/api/AuthenticatedContextRestController` (`GET /api/v1/security/me`). Contexte **transitoire, sans persistance** (aucune entite ni migration) : le sujet et l'emetteur viennent du token valide (`JwtClaimMapping.subject`, `jwt.getIssuer`), les autorites de `Authentication` ; jamais de token brut ni de donnee personnelle superflue (`SEC-M03`, `R33`). |
| `src/main/java/.../integration/identity/` | **Livre S5**, republication permissions, statut de compte | `AccountStatusVerifier` (interface SPI, `isActive(actorId)`), `AccountStatusUnavailableException`, `FailClosedAccountStatusVerifier` (repli `@Component` deny-by-default, actif tant que la verification reelle n'est pas activee), **`RestAccountStatusVerifier`** (client REST reel, active par `security.integrations.identity.account-status.enabled=true` : token `client_credentials` cache, renouvellement unique sur `401`, `GET /api/v1/internal/subjects/{subject}/status` — `200`+`ACTIVE` ⇒ actif, `200` autre statut ou `404` ⇒ inactif, reseau/5xx ⇒ `AccountStatusUnavailableException`, `SEC-F-021`/`AT-SEC-010`). **Republication `permissions`** : `IdentityPermissionsClient` (+Provider, token `client_credentials` Keycloak mis en cache/rafraichi sur 401, `POST /api/v1/internal/permissions` Identity, HTTP/1.1), `PermissionsSyncService` (+Provider, calcule les codes effectifs a la portee `PLATFORM` via `AssignmentService` puis publie — best-effort, compteur `security.identity.permissions.publish`), `PermissionsSyncEventListener` (`@TransactionalEventListener AFTER_COMMIT` sur evenements `SubjectPermissionsChangedEvent`/`RolePermissionsChangedEvent`), `IdentityIntegrationProperties` (`security.integrations.identity.*`). Declencheurs : `AssignmentServiceProvider` (create/state), `RoleServiceProvider` (permissions du role), `AssignmentRestController` (`POST /api/v1/assignments/permissions/resync`). Isole la dependance Identity (timeouts bornes, `R43`) sans cycle (R5). |
| `src/main/java/.../integration/keycloak/` | **Livre S9** | Client d'administration Keycloak : `KeycloakAdminSessionClient` (SPI : `listSessions(subject)` / `logout(subject)`), `KeycloakAdminSessionClientProvider` (`@Component`, token `client_credentials` mis en cache/rafraichi sur 401, `GET /admin/realms/{realm}/users/{id}/sessions`, `POST .../logout`, HTTP/1.1, timeouts bornes, `R43`), `KeycloakAdminProperties` (`security.keycloak.admin.*`), `KeycloakSessionRecord`, `SessionUnavailableException` (traduite en 503). Isole la dependance Keycloak (aucune FK/jointure, `SEC-R06`). |
| `src/main/java/.../session/` | **Livre S9** | `dtos/response/SessionResponse` (`id`, `ipAddress`, `start`, `lastAccess`), `services/SessionService` (interface), `services/providers/SessionServiceProvider` (delegue au client Keycloak, mapping DTO), `controllers/api/SessionRestController` (`GET /api/v1/security/sessions`, `DELETE /api/v1/security/sessions`). Le sujet est toujours derive du JWT (`R15`/`R18`), jamais du corps ; aucune table ni entite (PRD §4). |
| `src/main/java/.../policy/` | **Livre S6**, moteur S8 | `entities/` (`AuthorizationPolicy`, enum `PolicyState` DRAFT/ACTIVE/INACTIVE), `repository/` (`AuthorizationPolicyRepository`), `dtos/{request,response}/` (`PolicyCreateRequest`, `PolicyUpdateRequest`, `PolicyStateChangeRequest`, `PolicyResponse`, `PolicyEvaluationResponse`), `mapper/` (`PolicyMapper`), `services/` (`PolicyService`, `PolicyEvaluationService`), `services/providers/` (`PolicyServiceProvider`, `PolicyEvaluationServiceProvider`, `PolicyDefinitionParser`, `PolicyRule`), `controllers/api/` (`PolicyRestController` `POST/GET /api/v1/policies`, `GET/PUT /{id}`, `POST /{id}/state`). S6 : portee unique reutilisant `ScopeType` + `priority` (`DEC-POLICY-03`) ; versionnement leger (`@Version` + dates + audit `AuditTargetType.POLICY`) (`DEC-POLICY-04`). **S8** : `definition` = JSON structure versionne `{schemaVersion, effect, actions[], conditions[]}` (`schemaVersion=1`), valide a l'ecriture par `PolicyDefinitionParser` (400 si invalide, `DEC-S8-01`) ; `PolicyEvaluationServiceProvider` interprete les politiques `ACTIVE` applicables (PLATFORM ou portee cible), ordonnees par specificite puis `priority` puis `code` (`DEC-S8-03`), applique **deny-overrides** (`DEC-S8-02`) et calcule un `policyVersion` deterministe ≤32 (`DEC-S8-04`). Nul/vide = politique inerte (aucune migration). Aucun appel au repository d'un autre module (R5). |
| `src/main/java/.../indicator/` | **Livre S10** | `dtos/response/SecurityIndicatorsResponse` (records `StateCounts`/`PolicyStateCounts`/`DecisionCounts`), `services/SecurityIndicatorService` (interface), `services/providers/SecurityIndicatorServiceProvider` (agrege les comptages via les interfaces `Service` de `permission`/`role`/`assignment`/`policy`/`audit`, R5), `controllers/api/SecurityIndicatorRestController` (`GET /api/v1/security/indicators`, `@PreAuthorize("hasAuthority('security.audit.read')")`). Lecture seule, aucune donnee sensible (ni acteur, ni secret, ni token) ; reutilise la pagination bornee existante (une page de taille 1) pour compter sans charger ni exposer les lignes. |
| `src/main/resources/application*.yaml` | S0 + S1 + S5 + S7 + S9 + statut de compte | Base + profils `local`/`test`/`prod`, datasource/Flyway/JPA/Actuator/CORS/JWT externalises. S1 : `security.audit.retention.{change-audit-days,decision-audit-days}` (`OPEN-SEC-08`). S5 : `security.decision.{client-service-claim,account-status-claim}` (defauts `azp`/`account_status`, `OPEN-SEC-07`). S7 : profil `prod` expose `metrics` (`management.endpoints.web.exposure.include`) pour les metriques Micrometer (`DEC-S7-01`). Integration Identity : `security.integrations.identity.{base-url,token-uri,client-id,client-secret,connect-timeout,read-timeout}` (`IDENTITY_SERVICE_URL`, `KEYCLOAK_TOKEN_URI`, `IDENTITY_PERMISSIONS_CLIENT_*`, `IDENTITY_*_TIMEOUT`) et `security.integrations.identity.account-status.enabled` (`IDENTITY_ACCOUNT_STATUS_ENABLED`, defaut `false` = repli fail-closed ; `true` = `RestAccountStatusVerifier`). S9 : `security.keycloak.admin.{base-url,token-uri,realm,client-id,client-secret,connect-timeout,read-timeout}` (`KEYCLOAK_ADMIN_*`, defauts `PT2S`/`PT5S`, realm `aspen`). |
| `src/main/resources/db/migration/` | **S1 + S2 + S3 + S4 + S6 + catalogues** | `V1__create_audit_tables.sql` (`security_change_audit`, `authorization_decision_audit`, PK UUID, `TIMESTAMPTZ`, `CHECK`, index). S2 : `V2__create_permission_table.sql` (`security_permission`, `uq_security_permission_code`, `CHECK criticality/state`, index `domain`/`state`) ; `V3__seed_permissions.sql` (catalogue PRD §10). S3 : `V4__create_role_tables.sql` (`security_role` + `security_role_permission`, `uq_security_role_code`/`uq_security_role_permission`, `CHECK state`, FK role/permission, index). S4 : `V5__create_assignment_tables.sql` (`security_subject_role_assignment`, FK locale vers `security_role`, `CHECK scope_type/state`, `CHECK` coherence `scope_id`, **index unique fonctionnel** `(subject_id, role_id, scope_type, COALESCE(scope_id,''))`, index subject/scope/role/state). S6 : `V6__create_policy_table.sql` (`authorization_policy`, `uq_authorization_policy_code`, `CHECK scope_type/state`, `CHECK` coherence `scope_id` PLATFORM/non-PLATFORM, index `state`/`scope`). Catalogues : `V7__seed_security_admin_permissions.sql` (8 codes `security.<module>.<action>` alignes sur les `@PreAuthorize` des endpoints admin) ; `V8__seed_project_management_permissions.sql` (35 codes d'action emis par project-management-service, absents de V3/V7 — `GAP-CONTRACT-01`, marquage owner_only/criticite provisoire) ; `V9__seed_identity_permissions.sql` (11 codes d'action emis par identity-service, complement de V8). |
| `src/test/java/...` | S0 + S1 + S2 + S3 + S4 + S5 + S6 + S7 + S8 + S9 + S10 | `AbstractIntegrationTest` (Testcontainers PostgreSQL en **mode singleton**, `disabledWithoutDocker`), `SecurityIntegrationTest` (401/403/health/api-docs), `CorrelationIdFilterTest`, `SecurityErrorResponseWriterTest` ; S1 : `AuditSanitizerTest`, `AuditServiceProviderTest`, `AuditIntegrationTest` ; S2 : `PermissionServiceProviderTest`, `PermissionIntegrationTest` ; S3 : `RoleServiceProviderTest` (12), `RoleIntegrationTest` (9) ; S4 : `AssignmentServiceProviderTest` (14), `AssignmentIntegrationTest` (12) ; S5 : `AuthorizationDecisionServiceProviderTest` (10), `AuthorizationDecisionIntegrationTest` (9) ; S6 : `PolicyServiceProviderTest` (11), `PolicyIntegrationTest` (10) ; S7 : `AuthorizationDecisionServiceProviderTest` (+2 metriques Micrometer), `OpenApiContractTest` (3, contrat OpenAPI), `CrossScopeIsolationIntegrationTest` (4, isolation croisee des portees) ; S8 : `PolicyDefinitionParserTest` (9), `PolicyEvaluationServiceProviderTest` (8), `PolicyServiceProviderTest` (+1 validation de `definition`), `AuthorizationDecisionServiceProviderTest` (+2 deny-overrides/`policyVersion`), `AuthorizationDecisionIntegrationTest` (+2 politiques actives) ; republication permissions : `IdentityPermissionsClientProviderTest` (4, WireMock), `PermissionsSyncServiceProviderTest` (4, Mockito), `PermissionsSyncIntegrationTest` (3, Testcontainers + WireMock) ; contexte (`SEC-M03`) : `AuthenticatedContextIntegrationTest` (3, Testcontainers + WireMock JWKS : contexte d'un token valide sans exposer le token brut, 401 sans token, 401 signature invalide) ; statut de compte : `RestAccountStatusVerifierTest` (6, WireMock : actif, non actif, sujet inconnu 404, renouvellement du token sur 401, 5xx → indisponible, configuration incomplete → fail-closed). S9 : `KeycloakAdminSessionClientProviderTest` (4, WireMock : token admin, logout, config incomplete → fail-closed, 5xx Keycloak), `SessionServiceProviderTest` (4, Mockito), `SessionIntegrationTest` (4, Testcontainers + 2 WireMock JWKS/Keycloak). S10 : `SecurityIndicatorServiceProviderTest` (2, Mockito : agregation des comptages, zeros sans donnees), `SecurityIndicatorIntegrationTest` (3, Testcontainers : lecture des indicateurs pour `security.audit.read`, 401 sans token, 403 sans autorite). |
| Modules metier restants | **Aucun** | Les six modules metier (`audit`, `permission`, `role`, `assignment`, `decision`, `policy`) sont livres (S1–S6) et durcis (S7). |
| Documentation d'exploitation | **Livre S7** | `README.md` (racine : installation, config, execution, tests), `docs/RUNBOOK.md` (exploitation, *fail closed*, procedure de purge d'audit hors service), `docs/GUIDE_INTEGRATION.md` (flux Annexe A, contrats, client credentials ; provisoire tant que le contrat Identity est absent). |
| Build | `mvnw` / `.mvn/wrapper` presents | `mvnw clean verify` **vert** : **223 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK (JWT KCB : `JwtDecoderTest` 13, `JwtBearerIntegrationTest` 6, `JwtLoggingTest` 1, `JwtClaimMappingTest` 6 ; republication permissions : `IdentityPermissionsClientProviderTest` 4, `PermissionsSyncServiceProviderTest` 4, `PermissionsSyncIntegrationTest` 3 ; S9 : `KeycloakAdminSessionClientProviderTest` 4, `SessionServiceProviderTest` 4, `SessionIntegrationTest` 4 ; S10 : `SecurityIndicatorServiceProviderTest` 2, `SecurityIndicatorIntegrationTest` 3). |

### 2.1 Traceabilite S0 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-023` (sante/readiness) | `application.yaml` (probes), `SecurityConfig` (health public) | `SecurityIntegrationTest.healthEndpointIsPublic` |
| `SEC-F-024` (documentation API) | `OpenApiConfig`, springdoc | `SecurityIntegrationTest.apiDocsEndpointIsPublic` |
| `SEC-NF-006` (observabilite) | `CorrelationIdFilter`, pattern de logs | `CorrelationIdFilterTest`, `SecurityIntegrationTest` (`X-Correlation-Id`) |
| `SEC-NF-007` (securite) | `SecurityConfig`, `JwtConfig`, handlers 401/403 | `SecurityIntegrationTest` (401/403), `SecurityErrorResponseWriterTest` |
| `SEC-NF-009` (compatibilite Java 25) | `pom.xml`, build | `mvnw verify` vert |
| `AT-SEC-001` (JWT) | `JwtConfig` (signature/`iss`/`aud`/`exp`) | 401 sans token ; validation active par profil |
| `AT-SEC-015` (OpenAPI) | `OpenApiConfig` | `/v3/api-docs` public |
| `R2, R12, R13, R29, R34–R39, R41–R45, R47` | cf. classes ci-dessus | — |

### 2.2 Traceabilite S1 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-014` (historique des changements) | `audit/entities/SecurityChangeAudit`, `V1__create_audit_tables.sql`, `AuditRestController.GET /api/v1/audit/changes` | `AuditIntegrationTest.recordsAndExposesChangesAndDecisions` |
| `SEC-F-015` (audit des decisions) | `audit/entities/AuthorizationDecisionAudit`, `AuditRestController.GET /api/v1/audit/decisions` | `AuditIntegrationTest.recordsAndExposesChangesAndDecisions` |
| `SEC-S02` (journal des decisions simple : correlation + droits d'acces ; infrastructure deja presente) | `AuditRestController.GET /api/v1/audit/decisions` (`@PreAuthorize("hasAuthority('security.audit.read')")`, pagination bornee), `AuthorizationDecisionAuditResponse` (`correlationId`, `decision`, `reasonCode`, `actorId`, `clientService`) | `AuditIntegrationTest.recordsAndExposesChangesAndDecisions`, `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| `SEC-NF-008` (auditabilite) | `AuditServiceProvider`, `AuditService`, `AuditSanitizer` | `AuditServiceProviderTest`, `AuditSanitizerTest`, `AuditIntegrationTest` |
| `SEC-NF-010` (integrite, volet audit) | `V1__create_audit_tables.sql` (`NOT NULL`/`CHECK`/index, `TIMESTAMPTZ` UTC) | `AuditIntegrationTest` (Testcontainers PostgreSQL) |
| `AT-SEC-011` (expurgation des changements) | `AuditSanitizer.toSanitizedJson` | `AuditSanitizerTest`, `AuditIntegrationTest` (`afterState` sans secret) |
| `AT-SEC-012` (expurgation des decisions) | `AuditServiceProvider.recordDecision` | `AuditServiceProviderTest.recordDecisionStampsServerFields`, `AuditIntegrationTest` |
| `R7` (`@Transactional` providers uniquement) | `AuditServiceProvider` | tests providers (Mockito) + integration |
| `R9` (pagination bornee) | `AuditServiceProvider.pageable` (`1..100`, defaut 20) | `AuditServiceProviderTest.findChangesBoundsOversizedPage`, `AuditIntegrationTest.rejectsOutOfRangePageSize` |
| `R22–R26` (Flyway/UUID/TIMESTAMPTZ/contraintes/index) | `V1__create_audit_tables.sql` | `AuditIntegrationTest` |
| `R33` (ni token ni payload sensible dans l'audit) | `AuditSanitizer` (`SENSITIVE_FRAGMENTS`) | `AuditSanitizerTest` |

### 2.3 Traceabilite S2 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-002` (catalogue de permissions) | `permission/entities/Permission`, `PermissionRepository`, `PermissionServiceProvider`, `PermissionRestController` | `PermissionServiceProviderTest` (7), `PermissionIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `SEC-F-019` (versionnement + tracabilite) | `Permission.createdAt/updatedAt`, `@Version`, `PermissionServiceProvider.record` (audit avant/apres via `AuditService`) | `PermissionServiceProviderTest.createStampsServerFieldsAndAudits`, `updateAppliesFieldsAndAuditsBeforeAfter` |
| `R5` (module → interface `Service` d'un autre module) | `PermissionServiceProvider` injecte `AuditService` (jamais le repository `audit`) | `PermissionServiceProviderTest` (Mockito, audit verifie) |
| `R9` (pagination bornee `1..100`, defaut 20) | `PermissionServiceProvider.pageable` | `findAllRejectsNegativePage`, `findAllBoundsOversizedPageAndSortsByCode`, `PermissionIntegrationTest` (list) |
| `R21` (pas de suppression physique) | `PermissionRestController.POST /{id}/state`, `PermissionState` | `changeStateToInactiveAuditsDeactivation`, `lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `R27` (`@Version`, conflit → 409) | `Permission.version`, handler `ObjectOptimisticLockingFailureException` | `PermissionServiceProviderTest.updateAppliesFieldsAndAuditsBeforeAfter` |
| `R15` (codes status 201/400/403/404/409) | `PermissionRestController`, `GlobalExceptionHandler` (handlers 400/404/409) | `rejectsInvalidBody`, `rejectsInvalidStateFilter`, `writeRequiresManageAuthority`, `returnsNotFoundForUnknownId`, `rejectsDuplicateCode` |
| `R22/R24/R25/R26` (Flyway, UUID, `TIMESTAMPTZ`, contraintes, index) | `V2__create_permission_table.sql`, `V3__seed_permissions.sql` | `PermissionIntegrationTest` (Testcontainers PostgreSQL, `ddl-auto=validate`) |
| `AT-SEC-011` (changements journalises et expurges) | `PermissionServiceProvider.record` → `SecurityChangeAuditCommand` | `PermissionIntegrationTest` (audit `CREATION`/`DEACTIVATION` verifie) |

### 2.4 Traceabilite S3 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-001` (roles CRUD + desactivation) | `role/entities/Role`, `RoleRepository`, `RoleServiceProvider`, `RoleRestController` (`POST/GET/PUT /api/v1/roles`, `POST /{id}/state`) | `RoleServiceProviderTest` (12), `RoleIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `SEC-F-003` (association role ↔ permission) | `role/entities/RolePermission`, `RolePermissionRepository`, `RoleServiceProvider.grantPermission/revokePermission/findPermissions`, `RoleRestController` (`GET/POST/DELETE /{id}/permissions`) | `RoleServiceProviderTest.grantPermissionResolvesCodeAndAuditsAssignment`, `RoleIntegrationTest.grantAndRevokePermissionIsIdempotent`, `grantUnknownPermissionReturnsNotFound` |
| `SEC-F-019` (versionnement + tracabilite) | `Role.createdAt/updatedAt`/`@Version`, `RolePermission.grantedAt/grantedBy`, `RoleServiceProvider.record` (audit avant/apres) | `RoleServiceProviderTest.createStampsServerFieldsAndAudits`, `updateAppliesFieldsAndAuditsBeforeAfter`, `changeStateToInactiveAuditsDeactivation` |
| `R5` (module → interface `Service` d'un autre module) | `RoleServiceProvider` injecte `PermissionService` + `AuditService` (jamais leurs repositories) | `RoleServiceProviderTest` (Mockito, `PermissionService.findByCode`/`findAllByIds`) |
| `R9` (pagination bornee `1..100`, defaut 20) | `RoleServiceProvider.pageable` | `findAllRejectsNegativePage`, `findAllBoundsOversizedPageAndSortsByCode`, `RoleIntegrationTest` (list) |
| `R14` (idempotence affectation/revocation) | `RoleServiceProvider.grantPermission`/`revokePermission` (`findByRoleIdAndPermissionId` avant ecriture) | `grantPermissionIsIdempotentWhenAlreadyLinked`, `revokePermissionIsIdempotentWhenAbsent`, `RoleIntegrationTest.grantAndRevokePermissionIsIdempotent` |
| `R21` (pas de suppression physique) | `RoleRestController.POST /{id}/state`, `RoleState` | `changeStateToInactiveAuditsDeactivation`, `lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `R27` (`@Version`, conflit → 409) | `Role.version`, handler `ObjectOptimisticLockingFailureException` | `RoleServiceProviderTest.updateAppliesFieldsAndAuditsBeforeAfter` |
| `R15` (codes status 201/400/403/404/409) | `RoleRestController`, `GlobalExceptionHandler` | `rejectsInvalidBody`, `writeRequiresManageAuthority`, `returnsNotFoundForUnknownId`, `rejectsDuplicateCode`, `grantUnknownPermissionReturnsNotFound` |
| `R22/R24/R25/R26` (Flyway, UUID, `TIMESTAMPTZ`, contraintes, index) | `V4__create_role_tables.sql` | `RoleIntegrationTest` (Testcontainers PostgreSQL, `ddl-auto=validate`) |
| `AT-SEC-011` (changements journalises et expurges) | `RoleServiceProvider.record` → `SecurityChangeAuditCommand` (`ROLE`) | `RoleIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` (audit `CREATION`/`DEACTIVATION` verifie) |

### 2.5 Traceabilite S4 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-004` (affectation de roles a un acteur) | `assignment/entities/SubjectRoleAssignment`, `SubjectRoleAssignmentRepository`, `AssignmentServiceProvider.create`, `AssignmentRestController.POST /api/v1/assignments` | `AssignmentServiceProviderTest.createStampsServerFieldsAndAudits`, `AssignmentIntegrationTest.createIsIdempotentAndAudits` |
| `SEC-F-005` (portees PLATFORM/ORGANIZATION/PROJECT) | `SubjectRoleAssignment.scopeType/scopeId`, `AssignmentServiceProvider.normalizeScopeId`, `V5` (`CHECK` coherence `scope_id`) | `AssignmentServiceProviderTest.createRejectsPlatformWithScopeId`/`createRejectsOrganizationWithoutScopeId`, `AssignmentIntegrationTest.createRejectsInconsistentScope` |
| `SEC-F-009/010/016` (delegation controlee, protection Owner, anti-escalade) | `AssignmentServiceProvider.assertActorHolds` (regle de sous-ensemble, `heldPermissionCodes`) | `AssignmentServiceProviderTest.createRejectsWhenActorLacksPermission`/`changeStateRejectsWhenActorLacksPermission`, `AssignmentIntegrationTest.createRejectsEscalationWhenActorLacksPermission`/`changeStateRejectsEscalationOnOwnerRole` |
| `SEC-F-013` (consultation des droits effectifs) | `AssignmentServiceProvider.effectiveRights`, `SubjectRoleAssignmentRepository.findEffective`, `AssignmentRestController.GET /effective-rights` | `AssignmentServiceProviderTest.effectiveRightsUnionsPlatformAndScopeAndDeduplicates`, `AssignmentIntegrationTest.effectiveRightsUnionsPlatformAndScopeAndDeduplicates` |
| `SEC-F-018` (idempotence des affectations) | `AssignmentServiceProvider.create` (`findExisting` avant ecriture), index unique fonctionnel `V5` | `AssignmentServiceProviderTest.createIsIdempotentWhenAlreadyActive`/`createReactivatesInactiveWithoutDuplicating`, `AssignmentIntegrationTest.createIsIdempotentAndAudits` |
| `SEC-F-014/019` (tracabilite des changements) | `AssignmentServiceProvider.record` → `SecurityChangeAuditCommand` (`ASSIGNMENT`/`REVOCATION`) | `AssignmentServiceProviderTest.changeStateToInactiveAuditsRevocation`, `AssignmentIntegrationTest.createIsIdempotentAndAudits`/`changeStateDeactivatesAndAuditsRevocation` |
| `R5` (module → interface `Service` d'un autre module) | `AssignmentServiceProvider` injecte `RoleService` + `AuditService` (jamais leurs repositories) | `AssignmentServiceProviderTest` (Mockito, `RoleService.findByCode`/`findPermissions`/`findPermissionCodesByRoleIds`) |
| `R9` (pagination bornee `1..100`, defaut 20) | `AssignmentServiceProvider.pageable` | `findAllRejectsNegativePage`, `findAllBoundsOversizedPageAndSortsByCreatedAt` |
| `R14` (idempotence affectation) | `SubjectRoleAssignmentRepository.findExisting` + unicite fonctionnelle (acteur, role, portee) | `AssignmentIntegrationTest.createIsIdempotentAndAudits` |
| `R16` (refus par defaut / portee incoherente) | `AssignmentServiceProvider.normalizeScopeId` (`InvalidRequestException` → 400) | `AssignmentIntegrationTest.createRejectsInconsistentScope` |
| `R21` (pas de suppression physique) | `AssignmentRestController.POST /{id}/state`, `AssignmentState` | `AssignmentServiceProviderTest.changeStateToInactiveAuditsRevocation`, `AssignmentIntegrationTest.changeStateDeactivatesAndAuditsRevocation` |
| `R27` (`@Version`, conflit → 409) | `SubjectRoleAssignment.version`, handler `ObjectOptimisticLockingFailureException` | couvert par le mecanisme JPA (test explicite de concurrence differe) |
| `R15` (codes status 201/400/403/404) | `AssignmentRestController`, `GlobalExceptionHandler` | `createRejectsInconsistentScope` (400), `createRejectsEscalation...` (403), `createReturnsNotFoundForUnknownRole`/`findByIdReturnsNotFoundForUnknownId` (404), `listRequiresAuthentication` (401), `readRequiresReadAuthority`/`writeRequiresManageAuthority` (403) |
| `R22/R24/R25/R26` (Flyway, UUID, `TIMESTAMPTZ`, contraintes, index) | `V5__create_assignment_tables.sql` | `AssignmentIntegrationTest` (Testcontainers PostgreSQL, `ddl-auto=validate`) |

### 2.6 Traceabilite S5 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-006` (decision ALLOW/DENY) | `decision/services/providers/AuthorizationDecisionServiceProvider`, `AuthorizationDecisionRestController.POST /api/v1/authorization/decisions` | `AuthorizationDecisionServiceProviderTest.allowWhenActorHoldsPermissionInScope`, `AuthorizationDecisionIntegrationTest.allowWhenActorHoldsPermissionInScope` |
| `SEC-F-007` (refus par defaut) | `AuthorizationDecisionServiceProvider.evaluate` (ordre deterministe, aucun `ALLOW` implicite), `R16`/`R17` | `AuthorizationDecisionServiceProviderTest.denyUnknownActionWithoutResolvingRights`/`denyWhenActorLacksPermission`, `AuthorizationDecisionIntegrationTest.denyUnknownAction` |
| `SEC-F-008` (decision multi-criteres) | `AuthorizationDecisionServiceProvider` (portee + permission + statut du compte cumules) | `AuthorizationDecisionServiceProviderTest` (10), `AuthorizationDecisionIntegrationTest` (9) |
| `SEC-F-011/012` (separation organisations/projets) | portee traitee comme critere d'evaluation (`ScopeType`/`scopeId`) ; coherence imposee (`INCOHERENT_SCOPE`) | `AuthorizationDecisionServiceProviderTest.denyPlatformWithScopeId`/`denyNonPlatformWithoutScopeId`, `AuthorizationDecisionIntegrationTest.denyIncoherentScope` |
| `SEC-F-017` (decisions explicables) | `AuthorizationDecisionResponse.reasonCode` (`DecisionReasonCode` stable) | `AuthorizationDecisionServiceProviderTest` (assertions `reasonCode`), `AuthorizationDecisionIntegrationTest` |
| `SEC-F-021` (verification du compte) | `AccountStatusVerifier` + `FailClosedAccountStatusVerifier` (`integration/identity`), claim `account_status` (`DecisionProperties`) | `AuthorizationDecisionServiceProviderTest.denyWhenAccountClaimInactive`/`denySensitiveActionWhenIdentityUnavailable`/`allowSensitiveActionWhenIdentityConfirmsActive`/`denySensitiveActionWhenIdentityConfirmsInactive`, `AuthorizationDecisionIntegrationTest.failClosedForSensitiveActionWithoutIdentity` |
| `SEC-F-022` (client interservice) | `AuthorizationDecisionRestController.clientService(jwt)` (claim `azp`/`client_id`, jamais le corps), `OPEN-SEC-07` | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| `SEC-F-015` (audit des decisions) | `AuthorizationDecisionServiceProvider.record` → `AuditService.recordDecision` (`AuthorizationDecisionAuditCommand`) | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| `SEC-NF-003` (resilience / fail closed) | `AccountStatusUnavailableException` → `DENY` (`ACCOUNT_STATUS_UNAVAILABLE`), `R17` | `AuthorizationDecisionServiceProviderTest.denySensitiveActionWhenIdentityUnavailable`, `AuthorizationDecisionIntegrationTest.failClosedForSensitiveActionWithoutIdentity` |
| `R5` (module → interface `Service` d'un autre module) | `AuthorizationDecisionServiceProvider` injecte `AssignmentService`, `PermissionService`, `AuditService` (jamais leurs repositories) | `AuthorizationDecisionServiceProviderTest` (Mockito, droits effectifs verifies par `AssignmentService.effectiveRights`) |
| `R16` (refus par defaut) | `AuthorizationDecisionServiceProvider` (action inconnue / demande invalide / portee incoherente → `DENY`) | `denyUnknownActionWithoutResolvingRights`, `denyPlatformWithScopeId`, `denyNonPlatformWithoutScopeId` |
| `R18` (acteur ↔ appelant) | `clientService` derive du JWT ; `actorId` du corps confronte au contexte (`SecurityConfig`, `R31`) | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService`/`requiresAuthentication`/`requiresEvaluateAuthority` |
| `R17` (refus metier = `DENY` + `reasonCode`) | `Decision`, `DecisionReasonCode`, `AuthorizationDecisionResponse` | `AuthorizationDecisionServiceProviderTest` (assertions `decision`/`reasonCode`) |
| `R12`/`R38` (propagation `correlationId`) | `AuthorizationDecisionServiceProvider` (`MDC.get(CorrelationIdFilter.MDC_KEY)`) | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| `R15` (codes status) | `AuthorizationDecisionRestController` (`@PreAuthorize`), `GlobalExceptionHandler` (400) | `AuthorizationDecisionIntegrationTest.rejectsInvalidBody` (400), `requiresAuthentication` (401), `requiresEvaluateAuthority` (403) |
| `R31` (endpoints de decision proteges) | `AuthorizationDecisionRestController.EVALUATE = "hasAuthority('security.decision.evaluate')"` | `AuthorizationDecisionIntegrationTest.requiresEvaluateAuthority` |

### 2.7 Traceabilite S6 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-020` (administration des politiques) | `policy/entities/AuthorizationPolicy`, `AuthorizationPolicyRepository`, `PolicyServiceProvider`, `PolicyRestController` (`POST/GET /api/v1/policies`, `GET/PUT /{id}`, `POST /{id}/state`) | `PolicyServiceProviderTest` (11), `PolicyIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `SEC-F-019` (versionnement + tracabilite) | `AuthorizationPolicy.createdAt/updatedAt`/`@Version`, `PolicyServiceProvider.record` (audit avant/apres via `AuditService`) | `PolicyServiceProviderTest.createStampsServerFieldsAndAudits`/`updateAppliesFieldsAndAuditsBeforeAfter`, `PolicyIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` (audit `CREATION`/`UPDATE`/`DEACTIVATION`) |
| `SEC-F-010` (protection Owner, volet politique) | `AuthorizationPolicy.priority`/`scopeType`/`scopeId` (administration, sans arbitrage `DEC-POLICY-03`) | `PolicyIntegrationTest.createWithProjectScopePersistsScopeId` |
| `DEC-POLICY-01` (definition opaque) | `AuthorizationPolicy.definition` (TEXT conserve tel quel, jamais interprete) | `PolicyIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` (`definition` relue a l'identique) |
| `DEC-POLICY-02` (administration seule) | `PolicyServiceProvider` n'expose aucun moteur d'evaluation ; `policyVersion` du module `decision` non branche | absence de dependance `decision` ↔ `policy` (revue R5) |
| `R5` (module → interface `Service` d'un autre module) | `PolicyServiceProvider` injecte `AuditService` (jamais son repository) | `PolicyServiceProviderTest` (Mockito, audit verifie) |
| `R9` (pagination bornee `1..100`, defaut 20) | `PolicyServiceProvider.pageable` | `findAllRejectsNegativePage`, `findAllBoundsOversizedPageAndSortsByCode`, `PolicyIntegrationTest` (list) |
| `R14` (idempotence / unicite du code) | `AuthorizationPolicyRepository.existsByCode`, `uq_authorization_policy_code` | `createRejectsDuplicateCodeWithoutSaving`, `PolicyIntegrationTest.rejectsDuplicateCode` |
| `R16` (portee incoherente → 400) | `AuthorizationPolicyRepository`/`PolicyServiceProvider.normalizeScopeId` (`InvalidRequestException`), `V6` (`CHECK` coherence `scope_id`) | `createRejectsPlatformWithScopeId`/`createRejectsOrganizationWithoutScopeId`, `PolicyIntegrationTest.rejectsPlatformScopeWithScopeId`/`rejectsOrganizationScopeWithoutScopeId` |
| `R21` (pas de suppression physique) | `PolicyRestController.POST /{id}/state`, `PolicyState` (DRAFT/ACTIVE/INACTIVE) | `changeStateToInactiveAuditsDeactivation`, `PolicyIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` |
| `R27` (`@Version`, conflit → 409) | `AuthorizationPolicy.version`, handler `ObjectOptimisticLockingFailureException` | `createStampsServerFieldsAndAudits` (`version` initial), mecanisme JPA (test de concurrence differe) |
| `R15` (codes status 201/400/403/404/409) | `PolicyRestController`, `GlobalExceptionHandler` | `rejectsInvalidBody` (400), `rejectsPlatformScopeWithScopeId` (400), `writeRequiresManageAuthority` (403), `returnsNotFoundForUnknownId` (404), `rejectsDuplicateCode` (409) |
| `R31` (endpoints admin proteges) | `PolicyRestController.READ = "hasAuthority('security.policy.read')"`, `MANAGE = "hasAuthority('security.policy.manage')"` | `listRequiresAuthentication` (401), `readRequiresReadAuthority`/`writeRequiresManageAuthority` (403) |
| `R22/R24/R25/R26` (Flyway, UUID, `TIMESTAMPTZ`, contraintes, index) | `V6__create_policy_table.sql` | `PolicyIntegrationTest` (Testcontainers PostgreSQL, `ddl-auto=validate`) |

### 2.8 Traceabilite S7 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-NF-002` (performance : latence des decisions) | `AuthorizationDecisionServiceProvider` (`Timer` Micrometer `security.decision.latency`, tag `decision`) | `AuthorizationDecisionServiceProviderTest.recordsAllowDecisionAndLatencyMetrics`/`recordsDenyDecisionMetric` |
| `SEC-NF-006` (observabilite) | metriques `security.decisions` (`Counter`, tags `decision`/`reason`), `security.decision.errors` (`Counter`, tag `cause`) ; exposition Actuator (`prod`) | memes tests (`SimpleMeterRegistry`) |
| `R40` (Micrometer : latence, taux de `DENY`, erreurs) | `AuthorizationDecisionServiceProvider` (instrumentation `DEC-S7-01`) | `AuthorizationDecisionServiceProviderTest` (2 tests metriques) |
| `SEC-F-024` / `AT-SEC-015` (documentation API / OpenAPI) | `OpenApiConfig` (`securityServiceOpenApi`, `securityServiceErrorResponses`, schema `ApiErrorResponse`) ; `@Schema` sur `AuthorizationDecisionRequest`/`Response` | `OpenApiContractTest.publishesAllExpectedPaths`/`publishesDecisionAndErrorSchemas`/`documentsStandardErrorResponses` |
| `AT-SEC-016` / DoD §23 (portees testees contre les acces croises) | `decision` (evaluation par portee stricte, `OPEN-SEC-05`) | `CrossScopeIsolationIntegrationTest` (4 tests : org-A/org-B, proj-1/proj-2, ORGANIZATION↛PROJECT, PROJECT↛PLATFORM) |
| `DEC-S7-01` (perimetre metriques : decision seule) | instrumentation limitee a `AuthorizationDecisionServiceProvider` (aucun autre module instrumente) | revue R40 + tests metriques |
| `DEC-S7-02` (aucune purge auto, audit append-only) | aucun job de purge cote service ; `security.audit.retention.*` reste parametre documente | procedure documentee `docs/RUNBOOK.md` §5 (revue) |
| `DEC-S7-03` (tests de non-regression : isolation croisee) | `CrossScopeIsolationIntegrationTest` | 4 tests (ALLOW/DENY par portee) |
| `DEC-S7-04` (S7 sans moteur de politiques) | `policyVersion` reste `null`, `decision` n'evalue aucune politique | `OpenApiContractTest` (schema `AuthorizationDecisionResponse`) + revue R5 |
| `R11` (OpenAPI a jour) | `OpenApiConfig` (reponses 400/401/403/404/409) | `OpenApiContractTest` |
| `R15` (codes status documentes) | `OpenApiConfig.securityServiceErrorResponses` | `OpenApiContractTest.documentsStandardErrorResponses` (201/400/401/403/404/409) |
| `R50` (README, ADR = `DECISIONS.md`, runbook) | `README.md`, `docs/RUNBOOK.md`, `docs/GUIDE_INTEGRATION.md`, `DEC-S7-01..04` | revue documentaire |

### 2.9 Traceabilite S8 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-008` (decision multi-criteres : RBAC **et** politique) | `policy/services/providers/PolicyEvaluationServiceProvider` (moteur), `decision/services/providers/AuthorizationDecisionServiceProvider` (branchement) | `AuthorizationDecisionServiceProviderTest.denyWhenMatchingPolicyRestrictsGrantedPermission`/`allowExposesPolicyVersionOfMatchingNonRestrictivePolicy`, `AuthorizationDecisionIntegrationTest.denyWhenActivePolicyRestrictsGrantedPermission`/`activeAllowPolicyCannotGrantMissingPermission` |
| `SEC-F-017` (decisions explicables) | `DecisionReasonCode.POLICY_DENIED`, `AuthorizationDecisionResponse.policyVersion` (desormais alimente) | `AuthorizationDecisionServiceProviderTest.denyWhenMatchingPolicyRestrictsGrantedPermission` (`reasonCode`/`policyVersion`) |
| `SEC-F-020` (administration des politiques : `definition` interpretee) | `PolicyDefinitionParser` (validation a l'ecriture), `PolicyServiceProvider.create`/`update` | `PolicyDefinitionParserTest` (9), `PolicyServiceProviderTest.createRejectsInvalidDefinition`, `PolicyIntegrationTest` (`definition` JSON S8 valide) |
| `DEC-S8-01` (definition = JSON structure versionne) | `PolicyRule` (`schemaVersion`/`effect`/`actions`/`conditions`), `PolicyDefinitionParser` (schemaVersion=1, 400 si invalide, nul/vide inerte) | `PolicyDefinitionParserTest` (blank inerte, schemaVersion manquant/2, effect inconnu, JSON malforme, condition invalide, EQUALS multi-valeurs) |
| `DEC-S8-02` (restriction seule / deny-overrides) | `AuthorizationDecisionServiceProvider` (un `ALLOW` politique ne change rien ; un `DENY` correspondant prime) | `allowExposesPolicyVersionOfMatchingNonRestrictivePolicy`, `denyWhenMatchingPolicyRestrictsGrantedPermission`, `PolicyEvaluationServiceProviderTest` (DENY/ALLOW non restrictif) |
| `DEC-S8-03` (specificite puis priorite, deny-overrides) | `PolicyEvaluationServiceProvider.APPLICATION_ORDER` (PROJECT > ORGANIZATION > PLATFORM, puis `priority` decroissante, puis `code` croissant) | `PolicyEvaluationServiceProviderTest` (tri de specificite + deny-overrides) |
| `DEC-S8-04` (`policyVersion` deterministe ≤32) | `PolicyEvaluationServiceProvider.versionOf` (jointure `code@version` ordonnee, sinon SHA-256 tronque a 32 ; aucune correspondance → `null`) | `PolicyEvaluationServiceProviderTest` (aucune politique → `null`, hash >32, version `code@version`) |
| `SEC-F-006/007` (ALLOW/DENY, refus par defaut) | `PolicyEvaluationServiceProvider` (fail-closed : politique illisible ignoree, log WARN ; jamais d'`ALLOW` politique) | `PolicyEvaluationServiceProviderTest.ignoresUnreadableStoredDefinition` |
| `R5` (module → interface `Service` d'un autre module) | `AuthorizationDecisionServiceProvider` injecte `PolicyEvaluationService` (SPI) ; jamais le repository `policy` | `AuthorizationDecisionServiceProviderTest` (Mockito, `policyEvaluationService.evaluate` verifie) |
| `R16`/`R17` (refus par defaut, refus metier = `DENY` + `reasonCode`) | `AuthorizationDecisionServiceProvider` (`rbacAllowed && policy.denied()` → `DENY`/`POLICY_DENIED`) | `denyWhenMatchingPolicyRestrictsGrantedPermission` |
| `R44`/`R45` (JUnit 5/Mockito, Testcontainers PostgreSQL) | providers (Mockito) + integration (politique `ACTIVE` persistee via repository) | `PolicyEvaluationServiceProviderTest` (8, Mockito), `AuthorizationDecisionIntegrationTest` (Testcontainers, helper `saveActivePolicy`) |

### 2.10 Traceabilite S9 (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-S01` (consultation des sessions Keycloak) | `integration/keycloak/KeycloakAdminSessionClient` (+Provider), `GET /admin/realms/{realm}/users/{id}/sessions`, `session/SessionRestController.GET /api/v1/security/sessions` | `KeycloakAdminSessionClientProviderTest.listsSessionsWithAdminToken`, `SessionServiceProviderTest.mapsClientSessionsToResponses`/`returnsEmptyListWhenNoSession`, `SessionIntegrationTest.listsCurrentUserSessions` |
| `SEC-S01` (deconnexion contextualisee) | `KeycloakAdminSessionClient.logout`, `POST /admin/realms/{realm}/users/{id}/logout`, `session/SessionRestController.DELETE /api/v1/security/sessions` | `KeycloakAdminSessionClientProviderTest.logoutPostsToAdminEndpoint`, `SessionServiceProviderTest.delegatesLogoutToClient`, `SessionIntegrationTest.logoutDelegatesToKeycloak` |
| `SEC-R06` (logout aupres de l'autorite, sans fausse promesse de revocation immediate) | `SessionServiceProvider` (delegation best-effort Keycloak ; la reponse `204` ne promet pas une revocation immediate des JWT deja emis) | `SessionServiceProviderTest.delegatesLogoutToClient`, `SessionIntegrationTest.logoutDelegatesToKeycloak` (revue documentaire) |
| `SEC-R03` (information obligatoire indisponible → 503, jamais d'autorisation par defaut) | `SessionUnavailableException` → `GlobalExceptionHandler` (`SERVICE_UNAVAILABLE`, 503) | `SessionServiceProviderTest.propagatesUnavailableDependency`, `SessionIntegrationTest.returns503WhenKeycloakUnavailable` |
| `SEC-R02`/`R15`/`R18` (acteur derive du contexte, jamais du corps) | `SessionRestController` (`@AuthenticationPrincipal Jwt` → `JwtClaimMapping.subject`) | `SessionIntegrationTest.listsCurrentUserSessions`/`rejectsMissingToken` (401) |
| `SEC-R08`/`R31` (endpoints non anonymes) | `SecurityConfig` (deny-by-default, aucune route `sessions` publique) | `SessionIntegrationTest.rejectsMissingToken` (401) |
| `R4` (controleur fin, DTO uniquement) | `SessionRestController` (aucune entite, aucune dependance repository) | revue R4 + `SessionRestController` |
| `R6` (injection constructeur, DTO `record`) | `SessionRestController`/`SessionServiceProvider` (`@RequiredArgsConstructor`), `SessionResponse` (`record`) | revue + tests |
| `R32`/`R33` (secrets externalises, aucun token journalise) | `KeycloakAdminProperties` (config externalisee), `KeycloakAdminSessionClientProvider` (jeton jamais journalise) | revue + `KeycloakAdminSessionClientProviderTest` |
| `R43` (timeouts bornes sur appel externe) | `KeycloakAdminSessionClientProvider` (`connectTimeout`/`readTimeout`, defauts `PT2S`/`PT5S`) | `KeycloakAdminSessionClientProviderTest` (config incomplete/5xx) |
| `R44`/`R46` (JUnit 5/Mockito, WireMock) | providers (Mockito) + client (WireMock) + integration (Testcontainers + WireMock JWKS/Keycloak) | `SessionServiceProviderTest` (4), `KeycloakAdminSessionClientProviderTest` (4), `SessionIntegrationTest` (4) |

### 2.11 Traceabilite SEC-M03 (contexte authentifie courant : exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-M03` (contrat de contexte courant) | `context/controllers/api/AuthenticatedContextRestController` (`GET /api/v1/security/me`), `context/services/AuthenticatedContextService` (+Provider), `context/dtos/response/AuthenticatedContextResponse` | `AuthenticatedContextIntegrationTest.returnsCurrentContextForValidTokenWithoutExposingRawToken` |
| `SEC-M03` / `R02`/`R15`/`R18` (acteur derive du contexte, jamais du corps) | `AuthenticatedContextRestController` (`@AuthenticationPrincipal Jwt` → `JwtClaimMapping.subject`, `jwt.getIssuer`, `Authentication.getAuthorities`) | `AuthenticatedContextIntegrationTest.returnsCurrentContextForValidTokenWithoutExposingRawToken` |
| `SEC-R08`/`R31` (endpoint non anonyme, deny-by-default) | `SecurityConfig` (aucune route `me` publique) | `AuthenticatedContextIntegrationTest.rejectsMissingToken`, `rejectsTokenWithInvalidSignature` |
| `R33` (aucun token brut/secret expose) | `AuthenticatedContextResponse` (subject/issuer/autorites uniquement), `AuthenticatedContextServiceProvider` (normalisation) | `AuthenticatedContextIntegrationTest.returnsCurrentContextForValidTokenWithoutExposingRawToken` (assertion `doesNotContain(token)`) |
| `R4`/`R6` (controleur fin, DTO `record`, injection constructeur) | `AuthenticatedContextRestController` (aucune entite), `AuthenticatedContextResponse` (`record`) | revue R4 + test d'integration |
| `R1`/`R2` (module autonome, sans persistance) | `context/` (aucune entite, aucune migration, aucun repository) | revue + `mvnw clean verify` (Flyway v9 inchange) |

### 2.12 Traceabilite verification du statut de compte Identity (exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-F-021`/`AT-SEC-010` (attestation du compte avant action sensible) | `integration/identity/AccountStatusVerifier` (SPI), `RestAccountStatusVerifier` (client reel), `FailClosedAccountStatusVerifier` (repli), branchement `decision` | `RestAccountStatusVerifierTest` (6, WireMock), `AuthorizationDecisionServiceProviderTest` |
| `SEC-R03`/`R16`/`R17` (fail-closed : statut non confirmable → refus) | `AccountStatusUnavailableException`, `FailClosedAccountStatusVerifier`, `RestAccountStatusVerifier` (5xx/reseau/config incomplete → levee) | `RestAccountStatusVerifierTest.throwsUnavailableOnServerError`, `failsClosedWhenNotConfigured` |
| `R32`/`R33` (secrets externalises, aucun token journalise) | `IdentityIntegrationProperties`, `RestAccountStatusVerifier` (token jamais journalise) | revue + `RestAccountStatusVerifierTest` |
| `R43` (timeouts bornes) | `RestAccountStatusVerifier` (`connectTimeout`/`readTimeout` via `IdentityIntegrationProperties`) | `RestAccountStatusVerifierTest` (config incomplete) |
| `R44`/`R46` (JUnit 5/WireMock) | client REST isole par constructeur package-private | `RestAccountStatusVerifierTest` (6) |

### 2.13 Traceabilite S10 (indicateurs agreges : exigence → code → test)

| Exigence | Code | Test |
|---|---|---|
| `SEC-C01` (dashboard/indicateurs de securite) | `indicator/dtos/response/SecurityIndicatorsResponse`, `indicator/services/SecurityIndicatorService` (+Provider), `indicator/controllers/api/SecurityIndicatorRestController` (`GET /api/v1/security/indicators`) | `SecurityIndicatorServiceProviderTest.aggregatesCountsFromEachModuleService`/`returnsZeroCountsWhenNoData`, `SecurityIndicatorIntegrationTest.exposesIndicatorsForAuditReader` |
| `SEC-NF-006` (observabilite : indicateurs de refus/erreurs) | `SecurityIndicatorsResponse.DecisionCounts` (`allow`/`deny`) alimente par `AuditService.countDecisions(Decision)` | `SecurityIndicatorServiceProviderTest` (`DecisionCounts(10,4)`), `SecurityIndicatorIntegrationTest` (`decisions.allow`/`decisions.deny`) |
| `R5` (module → interface `Service` d'un autre module) | `SecurityIndicatorServiceProvider` injecte `PermissionService`/`RoleService`/`AssignmentService`/`PolicyService`/`AuditService` (jamais leurs repositories) | `SecurityIndicatorServiceProviderTest` (Mockito, agregation via les interfaces) |
| `R4`/`R6` (controleur fin, DTO `record`, injection constructeur) | `SecurityIndicatorRestController` (aucune entite), `SecurityIndicatorsResponse` (`record`) | revue R4 + test d'integration |
| `R9` (lecture bornee cote serveur) | `SecurityIndicatorServiceProvider` (pagination bornee, page de taille 1) — aucun chargement de lignes | revue + `SecurityIndicatorServiceProviderTest` |
| `R31`/`SEC-R08` (endpoint non anonyme, autorite dediee) | `SecurityIndicatorRestController.@PreAuthorize("hasAuthority('security.audit.read')")` | `SecurityIndicatorIntegrationTest.requiresAuthentication` (401), `requiresAuditAuthority` (403), `exposesIndicatorsForAuditReader` (200) |
| `R33` (aucune donnee sensible) | `SecurityIndicatorsResponse` (comptages uniquement : ni acteur, ni secret, ni token) | revue + `SecurityIndicatorIntegrationTest` |
| `R1`/`R2` (module autonome, sans persistance) | `indicator/` (aucune entite, aucune migration, aucun repository) | revue + `mvnw clean verify` (Flyway v9 inchange) |
| `R44`/`R45` (JUnit 5/Mockito, Testcontainers PostgreSQL) | provider (Mockito) + integration (Testcontainers, comptage reel) | `SecurityIndicatorServiceProviderTest` (2), `SecurityIndicatorIntegrationTest` (3) |

## 3. Regles transverses `R1…R50`

Chaque plan d'increment et chaque revue cite explicitement les regles `R#` concernees.

### Architecture (A)
- **R1** Un module = un package (minuscules, singulier) avec `entities/`, `repository/`, `dtos/{request,response}/`, `controllers/api/`, `mapper/`, `services/`, `services/providers/` (creer seulement les sous-packages utiles).
- **R2** Packages communs `configs/` et `enums/` ; aucune logique metier dans `configs`.
- **R3** Flux strict `Controller → Service (interface) → ServiceProvider → Repository/Mapper`.
- **R4** Controleur fin : jamais d'entite ni de repository, DTO uniquement.
- **R5** Un module n'appelle jamais le repository d'un autre module (passer par son interface `Service`) ; aucune dependance circulaire (SPI dans `configs/` si besoin).
- **R6** Injection par constructeur ; DTO en `record` quand possible.
- **R7** `@Transactional` uniquement sur les providers, transactions courtes, aucun appel reseau dans une transaction.

### API (B)
- **R8** `/api/v1`, JSON, ressources au pluriel, verbes HTTP corrects.
- **R9** Pagination/tri/filtrage bornes cote serveur (jamais de liste non bornee).
- **R10** DTO distincts creation/modification/reponse + `@Valid` partout.
- **R11** OpenAPI a jour.
- **R12** `X-Correlation-Id` propage.
- **R13** Erreurs via `@RestControllerAdvice`, schema unique `{timestamp, status, code, message, path, traceId}`, codes stables, aucun detail interne.
- **R14** Idempotence des affectations/revocations.
- **R15** Codes status coherents (201/204/400/401/403/404/409/422).

### Autorisation (C)
- **R16** Refus par defaut : action inconnue, demande invalide/incomplete, portee incoherente, ressource inconnue → jamais `ALLOW`.
- **R17** Refus metier = `DENY` + `reasonCode` stable (pas une erreur HTTP) ; erreur technique / requete mal formee / dependance indisponible jamais interpretee comme `ALLOW`.
- **R18** `actorId` libre ≠ preuve d'identite : coherence acteur ↔ contexte ↔ service appelant obligatoire.
- **R19** Isolation stricte entre organisations et projets ; un `ALLOW` ne vaut que pour l'action et la ressource demandees.
- **R20** Anti-escalade : un admin ne delegue pas ce qu'il ne possede pas ; Owner-only non transferables par delegation ordinaire.
- **R21** Pas de suppression physique de roles/permissions referencer : desactivation/archivage.

### Persistance (D)
- **R22** Flyway, une migration par evolution, jamais reecrire une migration appliquee.
- **R23** `ddl-auto=validate`, `open-in-view=false`.
- **R24** UUID, `TIMESTAMPTZ` UTC, `snake_case`.
- **R25** Contraintes `NOT NULL`/`UNIQUE`/`CHECK`.
- **R26** Index sur colonnes de filtre/jointure/tri (`actor_id`, portee, code permission).
- **R27** `@Version` pour les modifications concurrentes (409).
- **R28** Pas de N+1.

### Securite (E)
- **R29** JWT valide localement (signature, `iss`, `aud`, `exp`, refus `none`).
- **R30** Appels interservices authentifies (identite du service distincte de l'acteur).
- **R31** Endpoints admin et decision proteges.
- **R32** Secrets externalises, jamais dans Git/logs.
- **R33** Ni token, ni `Authorization`, ni payload complet, ni donnee perso superflue dans logs/audit.
- **R34** API stateless, CSRF desactive, `@EnableMethodSecurity` + `@PreAuthorize`.
- **R35** 401/403 en JSON (`AuthenticationEntryPoint` / `AccessDeniedHandler`).
- **R36** Routes publiques listees explicitement + `anyRequest().authenticated()`.
- **R37** CORS par liste d'origines.

### Observabilite (F)
- **R38** Logs structures avec `correlationId`.
- **R39** Actuator liveness/readiness, `show-details: never`.
- **R40** Micrometer (latence p95/p99 des decisions, taux de `DENY`, erreurs).
- **R41** Configuration par profil `local`/`test`/`prod` validee au demarrage.
- **R42** `.env` non versionne.
- **R43** Timeouts/retries bornes sur tout appel externe.

### Qualite (G)
- **R44** JUnit 5, Mockito.
- **R45** Testcontainers PostgreSQL (pas de base en memoire).
- **R46** Spring Security Test, WireMock si besoin.
- **R47** JaCoCo (indicateur, pas objectif), Spotless.
- **R48** Un test par bug corrige.
- **R49** Conventional Commits.
- **R50** README, ADR (=`DECISIONS.md`), runbook.

## 4. Plan d'increments

| Incr. | Contenu | Exigences principales | Regles `R#` cles | Bloque par |
|---|---|---|---|---|
| S0 | Socle : Boot, Flyway, Actuator, OpenAPI, erreurs JSON, `CorrelationId`, Resource Server JWT, 401/403 JSON, CORS, Testcontainers, Spotless, JaCoCo | `SEC-F-023/024`, `SEC-NF-001/005/006/007/009`, `AT-SEC-001/015` | R2, R13, R29–R39, R41–R45, R47 | **fait** (valeurs exactes d'audience/`iss` = `OPEN-SEC-07`) |
| S1 | `audit` : `security_change_audit`, `authorization_decision_audit`, service d'audit expurge | `SEC-F-014/015`, `SEC-NF-008` | R7, R22–R28, R33 | **fait** (`OPEN-SEC-08` ACTE le 2026-12-08) |
| S2 | `permission` : catalogue versionne, criticite, seed Flyway | `SEC-F-002` | R1–R7, R21–R26 | **fait** (`OPEN-SEC-01/02` ACTE le 2026-12-08) |
| S3 | `role` : CRUD/desactivation, association role ↔ permission | `SEC-F-001/003/019` | R5, R9, R14, R15, R21, R22–R27 | **fait** (`OPEN-SEC-01` ACTE le 2026-12-08 ; `OPEN-SEC-05` portee differee) |
| S4 | `assignment` : affectations par portee, delegation, Owner, anti-escalade, droits effectifs | `SEC-F-004/005/009/010/011/012/013/016/018`, `AT-SEC-005..008/013` | R14, R16–R21, R26–R28 | **fait** (`OPEN-SEC-02/05/09` ACTE le 2026-12-08 ; `SEC-F-010` option 1 : regle de sous-ensemble) |
| S5 | `decision` : API de decision deterministe, fail closed, client interservice, statut du compte | `SEC-F-006/007/008/017/021/022`, `AT-SEC-002..004/009/010/012` | R7, R16–R19, R29–R31, R40, R43 | **fait** (`OPEN-SEC-03/04/06/07` ACTE le 2026-12-08 ; `DEC-ALIGN-01` volet S5 ACTE : codes PRD + point d'adaptation) |
| S6 | `policy` : administration des politiques (definition opaque), portee + priorite, versionnement leger | `SEC-F-020/019` | R1–R7, R9, R14–R16, R21–R27, R31 | **fait** (`DEC-POLICY-01..04` ACTE le 2026-12-08 ; `OPEN-SEC-05` reutilise sans arbitrage) |
| S7 | Durcissement : metriques, OpenAPI complet, guide d'integration, README, runbook, tests de non-regression | `SEC-NF-002/003/004`, `AT-SEC-014..016`, DoD (§23) | R11, R38–R50 | **fait** (`DEC-S7-01..04` ACTE le 2026-12-08 ; `OPEN-SEC-08` clos, `OPEN-SEC-10` non bloquant) |
| S8 | `policy` → moteur d'evaluation : `definition` JSON structure, deny-overrides, `policyVersion` ; branchement dans `decision` | `SEC-F-006/007/008/017/020` | R1–R7, R16, R17, R44, R45 | **fait** (`DEC-S8-01..04` ACTE le 2026-12-09 ; aucune migration ; `policyVersion` desormais alimente) |
| S9 | `session` : consultation des sessions Keycloak de l'utilisateur courant + deconnexion contextualisee (client Keycloak Admin) | `SEC-S01`, `SEC-R02/R03/R06/R08` | R4, R6, R31, R32, R33, R43, R44, R46 | **fait** (`DEC-S9-01..03` ACTE le 2026-12-18 ; aucune migration, aucune entite ; indisponibilite Keycloak → 503) |
| S10 | `indicator` : indicateurs agreges de securite (volumes de gouvernance par etat + repartition ALLOW/DENY), lecture seule reservee a `security.audit.read` | `SEC-C01`, `SEC-NF-006` | R4, R5, R6, R9, R31, R33, R44, R45 | **fait** (`DEC-S10-01` ACTE le 2026-12-18 ; aucune migration, aucune entite, aucun repository) |

Familles d'API attendues (routes exactes a figer dans OpenAPI, non validees) : `/roles`, `/permissions`, `/assignments`, `/authorization/decisions`, `/policies`, `/audit`, `/actuator`.

## 5. Matrice de tracabilite : exigence → module → increment → tests

| Exigence | Module | Incr. | Tests prevus |
|---|---|---|---|
| SEC-F-001 role CRUD/desactivation | `role` | S3 | unit + API 201/409/404 |
| SEC-F-002 catalogue permissions | `permission` | S2 | seed Flyway + unit |
| SEC-F-003 role↔permission | `role` | S3 | unit + controle privileges |
| SEC-F-004 affectation roles | `assignment` | S4 | AT-SEC-013 |
| SEC-F-005 portees | `assignment` | S4 | AT-SEC-005 |
| SEC-F-006 decision ALLOW/DENY | `decision` | S5/S8 | `AuthorizationDecisionServiceProviderTest` (14), `AuthorizationDecisionIntegrationTest` (11) ; S8 : deny-overrides politique (`POLICY_DENIED`) |
| SEC-F-007 refus par defaut | `decision` | S5 | `AuthorizationDecisionServiceProviderTest.denyUnknownActionWithoutResolvingRights`, `AuthorizationDecisionIntegrationTest.denyUnknownAction` |
| SEC-F-008 decision multi-criteres | `decision`/`policy` | S5/S8 | `AuthorizationDecisionServiceProviderTest` (14) ; S8 : moteur `PolicyEvaluationServiceProviderTest` (8) + branchement (RBAC **et** politique) |
| SEC-F-009 delegation controlee | `assignment` | S4 | AT-SEC-007 |
| SEC-F-010 protection Owner | `assignment`/`policy` | S4/S6 | AT-SEC-006 |
| SEC-F-011 separation organisations | `decision`/`assignment` | S4/S5 | AT-SEC-005 |
| SEC-F-012 separation projets | `decision`/`assignment` | S4/S5 | AT-SEC-005 |
| SEC-F-013 consultation droits | `assignment` | S4 | API droits effectifs |
| SEC-F-014 historique changements | `audit` | S1 | AT-SEC-011 |
| SEC-F-015 audit decisions | `audit` | S1 | AT-SEC-012 |
| SEC-F-016 controle privileges | `assignment` | S4 | AT-SEC-008 |
| SEC-F-017 decisions explicables | `decision`/`policy` | S5/S8 | `AuthorizationDecisionServiceProviderTest` (`reasonCode` stable) ; S8 : `POLICY_DENIED` + `policyVersion` (`denyWhenMatchingPolicyRestrictsGrantedPermission`) |
| SEC-F-018 idempotence | `assignment` | S4 | AT-SEC-013 |
| SEC-F-019 versionnement | `role`/`permission`/`policy` | S3/S6 | unit + API ; `PolicyServiceProviderTest.createStampsServerFieldsAndAudits`/`updateAppliesFieldsAndAuditsBeforeAfter` |
| SEC-F-020 administration politiques | `policy` | S6/S8 | `PolicyServiceProviderTest` (12), `PolicyIntegrationTest.lifecycleCreatesReadsUpdatesDisablesAndAudits` (`DRAFT`→`ACTIVE`/`INACTIVE`) ; S8 : `definition` validee a l'ecriture (`PolicyDefinitionParserTest` 9) + moteur `PolicyEvaluationServiceProviderTest` (8) |
| SEC-F-021 verification du compte | `decision` | S5 | `denyWhenAccountClaimInactive`, `denySensitiveActionWhenIdentityUnavailable`, `AuthorizationDecisionIntegrationTest.failClosedForSensitiveActionWithoutIdentity` |
| SEC-F-022 client interservice | transversal | S0/S5 | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` (clientService du JWT) |
| SEC-F-023 sante/readiness | transversal | S0 | Actuator |
| SEC-F-024 documentation API | transversal | S0→S8 | AT-SEC-015 |
| SEC-S01 sessions Keycloak + deconnexion contextualisee | `session`/`integration/keycloak` | S9 | `KeycloakAdminSessionClientProviderTest` (4), `SessionServiceProviderTest` (4), `SessionIntegrationTest` (4) |
| SEC-S02 journal des decisions (correlation + droits d'acces) | `audit` | S1 (deja couvert) | `AuditIntegrationTest.recordsAndExposesChangesAndDecisions`, `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| SEC-S03 restriction/reveocation ciblee | — | non traite (conditionnel) | — |
| SEC-C01 dashboard/indicateurs de securite | `indicator` | S10 | `SecurityIndicatorServiceProviderTest` (2), `SecurityIndicatorIntegrationTest` (3) |
| SEC-NF-001 disponibilite | transversal | S0 | — |
| SEC-NF-002 performance | `decision` | S5/S7 | `AuthorizationDecisionServiceProviderTest.recordsAllowDecisionAndLatencyMetrics`/`recordsDenyDecisionMetric` (Micrometer) |
| SEC-NF-003 resilience | `decision` | S5 | `denySensitiveActionWhenIdentityUnavailable`, `AuthorizationDecisionIntegrationTest.failClosedForSensitiveActionWithoutIdentity` (fail closed) |
| SEC-NF-004 scalabilite | transversal | S7 | stateless |
| SEC-NF-005 maintenabilite | transversal | S0+ | — |
| SEC-NF-006 observabilite | transversal | S0 | — |
| SEC-NF-007 securite | transversal | S0+ | 401/403 |
| SEC-NF-008 auditabilite | `audit` | S1 | `AuditServiceProviderTest`, `AuditSanitizerTest`, `AuditIntegrationTest` |
| SEC-NF-009 compatibilite | transversal | S0 | build Java 25 |
| SEC-NF-010 integrite | `assignment`/`audit` | S1/S4 | Testcontainers |
| AT-SEC-001 JWT | transversal | S0 | 401/audience |
| AT-SEC-002/003/004 ALLOW/DENY/refus | `decision` | S5 | `AuthorizationDecisionIntegrationTest.allowWhenActorHoldsPermissionInScope`/`denyWhenActorLacksPermission`/`denyUnknownAction` |
| AT-SEC-005/006/007/008 portee/Owner/deleg./priv. | `assignment` | S4 | — |
| AT-SEC-009 client technique | transversal | S5 | `AuthorizationDecisionIntegrationTest.auditsDecisionWithCorrelationIdAndClientService` |
| AT-SEC-010 fail closed | `decision` | S5 | `AuthorizationDecisionServiceProviderTest.denySensitiveActionWhenIdentityUnavailable`, `AuthorizationDecisionIntegrationTest.failClosedForSensitiveActionWithoutIdentity` |
| AT-SEC-011/012 audit | `audit` | S1 | `AuditSanitizerTest`, `AuditIntegrationTest` |
| AT-SEC-013 idempotence | `assignment` | S4 | — |
| AT-SEC-014 base isolee | transversal | S7 | revue |
| AT-SEC-015 OpenAPI | transversal | S0/S7 | `OpenApiContractTest` (3 tests) |
| AT-SEC-016 tests integration | transversal | S0+ | Testcontainers ; S7 : `CrossScopeIsolationIntegrationTest` (isolation croisee) |

## 6. Points ouverts `OPEN-SEC-*` → increments bloques

| Point ouvert | Sujet | Bloque |
|---|---|---|
| OPEN-SEC-01 | Matrice roles/permissions par domaine | **ACTE** 2026-12-08 (option 3 : seed minimal + extension) → S2, S3 |
| OPEN-SEC-02 | Permissions Owner-only + regles de delegation | **ACTE** 2026-12-08 (option 3 : `owner_only` en base + delegation configurable) → S4 (+ seed S2) |
| OPEN-SEC-03 | Source du statut actif du compte | **ACTE** 2026-12-08 (option 3 : claim JWT + controle Identity pour les actions sensibles) → S5 |
| OPEN-SEC-04 | Contrat de contexte PM ↔ Security | **ACTE** 2026-12-08 (option 1 : contexte minimal fourni par le metier, aucune lecture de `project_db`) → S5 |
| OPEN-SEC-05 | Modele exact des portees + priorite global/org/projet | **ACTE** 2026-12-08 (option 1 : portee unique par affectation, droits effectifs = PLATFORM + portee strictement identique ; extensible en S6) → S4, S5, S6 ; volet **arbitrage de conflit des politiques** (specificite + `priority`, deny-overrides) ACTE en S8 (`DEC-S8-03`) → S8 |
| OPEN-SEC-06 | Politique de cache/invalidation | **ACTE** 2026-12-08 (option 1 : aucun cache au MVP) → S5 |
| OPEN-SEC-07 | Clients Keycloak, scopes, audiences, preuve acteur↔appelant | **ACTE** 2026-12-08 (option 1 : un client par service, audience dediee `security-service`, `clientService` du JWT) → S0, S5 |
| OPEN-SEC-08 | Duree de retention des journaux | **ACTE** 2026-12-08 (option 2 : duree par type, parametrable) → S1 ; enforcement arbitre en S7 (**clos**) : `DEC-S7-02` (aucune purge automatique, audit append-only, purge hors service) |
| OPEN-SEC-09 | Separation des taches / double validation | **ACTE** 2026-12-08 (option 1 : aucune double validation ; autorite unique `security.assignment.manage`) → S4 |
| OPEN-SEC-10 | Interface admin dediee vs integration existante | S7 (non bloquant MVP) |

Decisions de S6 (module `policy`, 2026-12-08, toutes **ACTE**) : `DEC-POLICY-01` (definition opaque + metadonnees), `DEC-POLICY-02` (administration seule, aucun moteur d'evaluation), `DEC-POLICY-03` (reutiliser `ScopeType` + `priority`, sans arbitrage de conflit), `DEC-POLICY-04` (versionnement leger : `@Version` + dates + audit). Ces decisions prolongent `OPEN-SEC-05` (EXTENSIBLE) sans le rouvrir.

Decisions de S7 (durcissement, 2026-12-08, toutes **ACTE**) : `DEC-S7-01` (metriques limitees au module `decision`), `DEC-S7-02` (aucune purge automatique d'audit ; purge hors service, cf. `docs/RUNBOOK.md`), `DEC-S7-03` (tests de non-regression = isolation croisee des portees), `DEC-S7-04` (S7 sans moteur d'evaluation des politiques ; `policyVersion` reste `null`). `OPEN-SEC-08` est **clos** ; `OPEN-SEC-10` (interface admin) reste non bloquant, hors perimetre S7.

Decisions de S8 (moteur d'evaluation, 2026-12-09, toutes **ACTE**) : `DEC-S8-01` (`definition` = JSON structure versionne `{schemaVersion, effect, actions[], conditions[]}`, `schemaVersion=1`, valide a l'ecriture, nul/vide inerte, **aucune migration**), `DEC-S8-02` (restriction seule / **deny-overrides** : une politique n'accorde jamais au-dela du RBAC ; un `DENY` correspondant → `DENY`/`POLICY_DENIED`), `DEC-S8-03` (arbitrage = specificite decroissante PROJECT > ORGANIZATION > PLATFORM, puis `priority` decroissante, puis `code` croissant ; resultat regi par deny-overrides — leve le volet arbitrage d'`OPEN-SEC-05`), `DEC-S8-04` (`policyVersion` = empreinte deterministe ≤32 sur les politiques correspondantes, sinon SHA-256 tronque ; aucune correspondance → `null`). `DEC-S8-01/03` prolongent `DEC-POLICY-01` (definition des lors interpretee) et `OPEN-SEC-05` (option arbitrage de conflit) sans rouvrir leurs volets deja ACTES.

Decisions de S9 (sessions, 2026-12-18, toutes **ACTE**) : `DEC-S9-01` (consultation du perimetre = Keycloak Admin REST `GET /admin/realms/{realm}/users/{id}/sessions`, client `client_credentials` dedie habilite `manage-users` ; aucune table ni entite, conforme PRD §4 « ne creer aucune table pour … sessions Keycloak »), `DEC-S9-02` (deconnexion contextualisee = `POST .../logout` sur le sujet issu du token courant uniquement ; `204` ne promet pas la revocation immediate des JWT deja emis, `SEC-R06`), `DEC-S9-03` (indisponibilite Keycloak Admin → `503 SERVICE_UNAVAILABLE` via `SessionUnavailableException`, aucun repli ni cache local — fail-closed, `SEC-R03`/`R17`). Ces decisions prolongent `SEC-S01` (Should) et `SEC-M05` sans rouvrir `OPEN-SEC-07` (clients Keycloak).

Decision de S10 (indicateurs, 2026-12-18, **ACTE**) : `DEC-S10-01` (`GET /api/v1/security/indicators` — instantane en lecture seule agregeant, **via les interfaces `Service` de chaque module** (R5) et **sans aucune persistance propre** (aucune entite, migration ni repository), les volumes de gouvernance par etat (`permissions`/`roles`/`assignments`/`policies`) et la repartition `ALLOW`/`DENY` des decisions journalisees ; acces reserve a l'autorite transverse `security.audit.read`, aucune donnee sensible). Realise le volet « dashboard/indicateurs de securite » de `SEC-C01` (Could, traite apres stabilite des Must/Should) et sert `SEC-NF-006` (indicateurs de refus). Le comptage des decisions reutilise l'audit existant (`AuditService.countDecisions`) ; les volumes de gouvernance reutilisent la pagination bornee existante (page de taille 1), sans charger ni exposer les lignes.

Note de couverture `SEC-S02` (2026-12-18) : `SEC-S02` (Should — « Journal des decisions simple, avec correlation et droits d'acces, si infrastructure deja presente ») est **deja realise par le module `audit` (S1)** — `GET /api/v1/audit/decisions` expose `correlationId`, `decision`, `reasonCode`, `actorId`, `clientService`, est pagine borne (`1..100`) et resserve a `security.audit.read` (`@PreAuthorize`). Aucun code ni increment supplementaire ; tracabilite §2.2 (S1) et §5. `SEC-S03` (restriction/reveocation ciblee) et `SEC-C02` (notifications/federation) restent **non traites** : conditionnels (« si autorites et enforcement existent et sont qualifies »), aucune autorite qualifiee au MVP (le logout de session S9 en est le seul volet).

Notes de completion (rattrapage de tracabilite, 2026-12-18) : le module `context` (`SEC-M03`, commit `0ff0cfa`) expose `GET /api/v1/security/me` avec un contrat derive exclusivement du token valide (`sub`/`iss`/autorites), sans persistance ni token brut (`R33`) — tracabilite §2.11. La verification reelle du statut de compte via Identity (`integration/identity/RestAccountStatusVerifier`, commit `5633271`) realise le volet S5 « statut du compte » d'`OPEN-SEC-03` (`RestAccountStatusVerifier` active par `security.integrations.identity.account-status.enabled=true`, sinon repli `FailClosedAccountStatusVerifier` deny-by-default) — tracabilite §2.12. Les catalogues `V8`/`V9` completent le seed des codes d'action emis par project-management-service et identity-service (`GAP-CONTRACT-01`), sans modifier le schema.

## 7. Contradictions et zones floues (ouvertes)

| # | Constat | Statut |
|---|---|---|
| C1 | package racine `fr.ece.security_service` (existant) vs `security_service` (`DEC-ARB-04`) | **resolu** 2026-12-08 : `fr.ece.security_service` conserve |
| C2 | `pom.xml` Boot 4.2.0 / artifactId `security-service` vs alignement Identity | en attente du `pom.xml` Identity |
| C3 | nommage codes permission PRD (pointe) vs Identity (`USER_CREATE`…) | **partiellement resolu** 2026-12-08 : codes PRD retenus + point d'adaptation ; contrat Identity manquant (`DEC-ALIGN-01`) |
| C4 | route decision PRD vs contrat REST Identity | **resolu** 2026-12-08 : route PRD `POST /api/v1/authorization/decisions` exposee (`DEC-ALIGN-01` volet S5) |
| C5 | modules Testcontainers (nommage Boot 4) | **resolu** 2026-12-08 : `testcontainers-postgresql` / `testcontainers-junit-jupiter`, `org.testcontainers.postgresql.PostgreSQLContainer` |
| C6 | `subject_permission_assignment` (permission directe) au MVP ? | **resolu** 2026-12-08 : non active au MVP (`OPEN-SEC-02`) |
| C7 | `requestId` vs `correlationId` | **resolu** 2026-12-08 : un seul champ `correlationId` (`X-Correlation-Id`, OpenAPI S5) |
| C8 | origine de `clientService` (JWT vs corps) | **resolu** 2026-12-08 : derive du JWT (`azp`/`client_id`, `OPEN-SEC-07`) |
| C9 | prefixe de table `security_` conserve ? | **resolu** 2026-12-08 : prefixe `security_` confirme |
| C10 | exclusions du doc securite JWT | `DEC-ARB-01` |
