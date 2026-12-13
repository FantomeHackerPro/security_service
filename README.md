# ASPEN — Security Service

Service d'autorisation centralise d'ASPEN. Il **autorise** (ne rend jamais de decision
d'identite) : catalogue de permissions, roles, affectations par portee, API de decision
deterministe et *fail closed*, administration de politiques et audit.

> Responsabilites separees : **Keycloak** authentifie, **Identity Service** gere profil et statut
> du compte, **Project Management Service** gere organisations, projets et memberships. Security
> Service ne partage aucune base avec ces services (aucune FK, aucune jointure, communication
> REST/JSON uniquement). Voir `docs/AGENTS.md` §1.

## 1. Perimetre fonctionnel

| Module | API | Role |
|---|---|---|
| `permission` | `/api/v1/permissions` | Catalogue versionne des permissions atomiques |
| `role` | `/api/v1/roles` | Roles et association role ↔ permission |
| `assignment` | `/api/v1/assignments` | Affectations de roles par portee, droits effectifs |
| `decision` | `/api/v1/authorization/decisions` | Decision `ALLOW`/`DENY` deterministe |
| `policy` | `/api/v1/policies` | Administration des politiques (definition opaque) |
| `audit` | `/api/v1/audit` | Historique des changements et des decisions |

Contrats et regles : `docs/PRD_ASPEN_Security_Service_v1_0.md`, `docs/AGENTS.md`,
`docs/DECISIONS.md`.

## 2. Prerequis

- **Java 25** (le projet est compile et cible sur Java 25, `SEC-NF-009`).
- **Maven** : utiliser le wrapper fourni (`./mvnw`, `mvnw.cmd`), pas d'installation locale requise.
- **Docker** pour les tests d'integration (Testcontainers, PostgreSQL 17-alpine).
- **PostgreSQL** (base `security_db`) pour l'execution locale.

## 3. Configuration

Toute la configuration sensible est **externalisee par variables d'environnement** (`R32`, `R41`).
Valeurs par defaut entre parentheses.

| Variable | Description | Profil |
|---|---|---|
| `SECURITY_DB_URL` | URL JDBC (`jdbc:postgresql://localhost:5432/security_db` en `local`) | tous |
| `SECURITY_DB_USERNAME` / `SECURITY_DB_PASSWORD` | Identifiants base | tous |
| `SECURITY_JWT_ISSUER_URI` | Emetteur attendu (`iss`), ex. `http://localhost:8080/realms/aspen` (**requis**) | tous |
| `SECURITY_JWT_JWK_SET_URI` | URI du jeu de cles (signature) ; a defaut, decouverte via `issuer-uri` | tous |
| `SECURITY_JWT_AUDIENCES` | Audiences acceptees (`aud`), ex. `security-service` (**requis**, PO-1) | tous |
| `SECURITY_JWT_CLOCK_SKEW` |Tolerance `exp`/`nbf` (`PT30S`, PO-6) | tous |
| `SECURITY_JWT_PERMISSIONS_CLAIM` | Nom du claim JWT liste des codes de permission (`permissions`) | tous |
| `IDENTITY_SERVICE_URL` | URL de base d'Identity Service pour la republication des permissions | tous |
| `KEYCLOAK_TOKEN_URI` | Endpoint token OpenID du realm (client_credentials) | tous |
| `IDENTITY_PERMISSIONS_CLIENT_ID` / `IDENTITY_PERMISSIONS_CLIENT_SECRET` | Client technique `aspen-security-service` | tous |
| `IDENTITY_CONNECT_TIMEOUT` / `IDENTITY_READ_TIMEOUT` | Timeouts de l'appel Identity (`PT2S`/`PT5S`) | tous |
| `SECURITY_CORS_ALLOWED_ORIGIN(S)` | Origines CORS (liste) | `local`/`prod` |
| `SECURITY_DECISION_CLIENT_SERVICE_CLAIM` | Claim JWT portant le client appelant (`azp`) | tous |
| `SECURITY_DECISION_ACCOUNT_STATUS_CLAIM` | Claim JWT du statut du compte (`account_status`) | tous |
| `SECURITY_AUDIT_CHANGE_RETENTION_DAYS` / `SECURITY_AUDIT_DECISION_RETENTION_DAYS` | Duree de conservation (parametre documente, cf. `docs/RUNBOOK.md`) | tous |
| `SERVER_PORT` | Port d'ecoute (`8081`) | tous |

Profils disponibles : `local` (defauts de developpement, SQL verbeux), `test` (Testcontainers),
`prod` (aucune valeur par defaut : tout doit etre fourni). Les secrets ne sont **jamais** commites
(`.env` non versionne).

## 4. Execution locale

```bash
# Base PostgreSQL
createdb security_db   # ou via docker run -p 5432:5432 postgres:17-alpine

# Demarrage (profil local)
./mvnw spring-boot:run -Dspring-boot.run.profiles=local
```

Au demarrage, Flyway applique les migrations `V1..V6` (`ddl-auto=validate` verifie le schema).
Endpoints utiles :

- Sante / readiness : `GET /actuator/health`
- Documentation OpenAPI : `GET /v3/api-docs`, Swagger UI : `GET /swagger-ui.html`

## 5. Securite des API

Toutes les routes sont **authentifiees** (`R36`) sauf : `/actuator/health*`, `/actuator/info`,
`/v3/api-docs/**`, `/swagger-ui/**`. Le JWT est valide **localement** (signature, `iss`, `aud`,
`exp`, refus `none`, `R29`). Les endpoints sont ensuite proteges par autorite (`R31`) :

| Autorite | Portee |
|---|---|
| `security.permission.read` / `security.permission.manage` | Catalogue de permissions |
| `security.role.read` / `security.role.manage` | Roles et associations |
| `security.assignment.read` / `security.assignment.manage` | Affectations et droits effectifs |
| `security.decision.evaluate` | API de decision |
| `security.policy.read` / `security.policy.manage` | Politiques |
| `security.audit.read` | Historique d'audit |

Reponses d'erreur uniformes (`R13`) : `{ timestamp, status, code, message, path, traceId }`, en
401 (non authentifie) et 403 (non autorise) JSON. Chaque reponse propage `X-Correlation-Id`
(`R12`, `R38`). Guide d'appel interservices : `docs/GUIDE_INTEGRATION.md`.

## 6. Tests et verification

```bash
./mvnw verify
```

- Tests unitaires des providers (Mockito) et tests d'integration (Testcontainers PostgreSQL,
  `disabledWithoutDocker=true`) ; le conteneur est demarre une seule fois (mode singleton).
- `verify` execute aussi **Spotless** (google-java-format 1.27.0) et **JaCoCo**.
- Sans Docker, les tests d'integration sont ignores ; le reste reste execute.

## 7. Observabilite

- **Logs structures JSON** (format Logstash, `logging.structured.format.console`, surchargeable par
  `LOGGING_STRUCTURED_FORMAT`) avec `correlationId` du MDC (`R38`, KCB-013).
- **Actuator** : `health` (liveness/readiness, `show-details: never`) et `info`.
- **Metriques Micrometer** (`R40`, `DEC-S7-01`), exposees en profil `prod`
  (`management.endpoints.web.exposure.include` = `health,info,metrics`) :
  - `security.decision.latency` — `Timer` de latence d'une evaluation (tag `decision`) ;
  - `security.decisions` — `Counter` des decisions (tags `decision` = `ALLOW`/`DENY`, `reason`) ;
  - `security.decision.errors` — `Counter` des erreurs techniques (tag `cause`).

## 8. Documentation

| Document | Contenu |
|---|---|
| `docs/PRD_ASPEN_Security_Service_v1_0.md` | Exigences fonctionnelles et non fonctionnelles |
| `docs/AGENTS.md` | Regles non negociables (`R#`) |
| `docs/INDEX.md` | Hierarchie documentaire, tracabilite, plan d'increments |
| `docs/DECISIONS.md` | Journal des arbitrages (ACTE / PROPOSITION) |
| `docs/RUNBOOK.md` | Exploitation : fail-closed, sante, retention d'audit |
| `docs/GUIDE_INTEGRATION.md` | Contrats et flux d'appel interservices |
