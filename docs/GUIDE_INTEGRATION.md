# GUIDE D'INTEGRATION — Security Service

Guide a destination des services consommateurs (Project Management Service et autres) pour appeler
l'API de decision d'autorisation. **Statut : provisoire** — l'alignement complet du contrat avec
l'Identity Service (`DEC-ALIGN-01`, `C3` : cartographie des codes d'action) reste a figer des
reception de `docs/contrats/security-service.md`. Les routes exposees sont queries par le PRD.

## 1. Flux d'autorisation type (PRD Annexe A)

1. Le frontend envoie une requete metier avec le **JWT Keycloak** de l'utilisateur.
2. Le service consommateur (ex. PM) valide localement signature, `iss`, `aud` et `exp`.
3. Il identifie l'**acteur** a partir du JWT valide et prepare le **contexte fiable** de la
   ressource (`scopeType`/`scopeId`, `resourceType`/`resourceId`).
4. Il appelle Security Service via **REST/JSON**, avec sa **propre identite technique**
   (client credentials) et le contexte necessaire.
5. Security Service authentifie le client appelant, verifie la **coherence de l'acteur** et evalue
   roles, permissions, portee et statut du compte.
6. Il retourne `ALLOW` ou `DENY` avec `decisionId` et `reasonCode`.
7. Le service consommateur **execute l'operation uniquement en cas de `ALLOW`** ; sinon il refuse.
8. En cas de **timeout, panne ou reponse invalide**, il **refuse** l'operation protegee.

> Principe : un `ALLOW` ne vaut que pour **l'action et la ressource demandees** (`R19`). Le service
> appelant ne doit **jamais** inferer d'autres droits.

## 2. Authentification (client credentials, OPEN-SEC-07)

- Le service consommateur s'authentifie aupres de **Keycloak** via le flux **Client Credentials**
  (un client OAuth2 **par service**, audience dediee `security-service`).
- Le JWT obtenu est transmis dans l'en-tete `Authorization: Bearer <token>`.
- Le **client appelant** (`clientService`) est derive du **JWT** (claim `azp`, repli `client_id`),
  **jamais** du corps de la requete. Un client inconnu est rejete.
- L'`actorId` (utilisateur cible) est un identifiant **stable** fourni par Identity ; il est
  confronte au contexte et n'est **pas** une preuve d'identite a lui seul (`R18`).

En-tetes :

| En-tete | Obligatoire | Role |
|---|---|---|
| `Authorization` | oui | `Bearer <JWT>` du service appelant |
| `Content-Type` | oui | `application/json` |
| `X-Correlation-Id` | recommande | Traçabilite bout en bout (`R12`) ; genere cote serveur si absent |

### 2.1 Contrat JWT et mapping des claims (KCB-001 a KCB-004, KCB-011, KCB-012)

Le Security Service est un **Resource Server OAuth2** : il valide **localement** chaque JWT emis
par le realm Keycloak `aspen` (signature JWKS avec cache et rotation, `iss` exact, `aud`, `exp`/`nbf`
avec tolerance d'horloge). Token absent, malforme, expire, de mauvaise audience ou de mauvais
emetteur → **401** JSON uniforme ; jamais de détail interne. Un token etranger au realm (ex.
Google) est rejete par l'emetteur strict (KCB-011).

Mapping commun des claims (KCB-004, PO-2 — implementé par `JwtClaimMapping`) :

| Claim JWT | Usage ASPEN | Source du nom |
|---|---|---|
| `sub` | Identifiant ASPEN de reference de l'acteur (`actorId`) | standard OIDC |
| `azp` (repli `client_id`) | Service appelant (client technique) | `security.decision.client-service-claim` (defaut `azp`) |
| `account_status` | Statut du compte ASPEN (`ACTIVE`/`INACTIVE`…) | `security.decision.account-status-claim` (defaut `account_status`) |
| `email` | Coordonnees du compte | standard OIDC |
| `preferred_username` | Nom d'utilisateur realm | standard OIDC |
| `realm_access.roles` | Roles **techniques** realm Keycloak — jamais des permissions metier ASPEN | convention Keycloak |

Configuration (toutes externalisees, obligatoires au demarrage — *fail fast*) :

| Variable | Defaut | Role |
|---|---|---|
| `SECURITY_JWT_ISSUER_URI` | — (requis) | Emetteur exact attendu (`iss`), ex. `https://keycloak:8443/realms/aspen` |
| `SECURITY_JWT_JWK_SET_URI` | optionnel | URI JWKS directe ; a defaut, decouverte via `issuer-uri` |
| `SECURITY_JWT_AUDIENCES` | `security-service` | Audience(s) acceptee(s) (`aud`) — PO-1 `[A VALIDER]` |
| `SECURITY_JWT_CLOCK_SKEW` | `PT30S` |Tolerance `exp`/`nbf` — PO-6 `[A VALIDER]` |

## 3. Contrat de decision

### Requete — `POST /api/v1/authorization/decisions`

Autorite requise : `security.decision.evaluate`.

| Champ | Type | Obligatoire | Description |
|---|---|---|---|
| `actorId` | string (≤128) | oui | Identifiant stable de l'acteur (Identity) |
| `action` | string (≤128) | oui | Code atomique de l'action (catalogue de permissions) |
| `resourceType` | string (≤64) | non | Type de la ressource visee |
| `resourceId` | string (≤128) | non | Identifiant de la ressource visee |
| `scopeType` | enum | non | `PLATFORM` (defaut) / `ORGANIZATION` / `PROJECT` |
| `scopeId` | string (≤128) | selon portee | Obligatoire pour `ORGANIZATION`/`PROJECT`, interdit pour `PLATFORM` |
| `context` | objet | non | Contexte fiable complementaire, minimal |

Exemple :

```json
{
  "actorId": "user-42",
  "action": "project.read",
  "resourceType": "project",
  "resourceId": "project-456",
  "scopeType": "PROJECT",
  "scopeId": "project-456"
}
```

### Reponse — `200 OK`

| Champ | Type | Description |
|---|---|---|
| `decision` | `ALLOW` / `DENY` | Resultat deterministe |
| `decisionId` | string | Identifiant de la decision (tracabilite / audit) |
| `reasonCode` | string | Code de motif stable (`ALLOWED`, `MISSING_PERMISSION`, `UNKNOWN_ACTION`, `INCOHERENT_SCOPE`, `ACCOUNT_INACTIVE`, `ACCOUNT_STATUS_UNAVAILABLE`) |
| `policyVersion` | string | Version de politique evaluee (`null` au MVP, `DEC-POLICY-02`/`DEC-S7-04`) |
| `evaluatedAt` | date-time | Horodatage de l'evaluation (UTC) |
| `correlationId` | string | Identifiant de correlation propage |

Exemple :

```json
{
  "decision": "ALLOW",
  "decisionId": "0f2b...c1",
  "reasonCode": "ALLOWED",
  "policyVersion": null,
  "evaluatedAt": "2026-12-08T16:20:31Z",
  "correlationId": "b7c1-..."
}
```

> Un **refus metier** est un `DENY` avec `reasonCode` — ce **n'est pas** une erreur HTTP (`R17`).
> Traiter `200` + `DENY` comme un refus normal, en journalisant le `reasonCode`.

## 4. Gestion des erreurs

Schema d'erreur unique (`R13`) :

```json
{
  "timestamp": "2026-12-08T16:20:31Z",
  "status": 400,
  "code": "VALIDATION_ERROR",
  "message": "requete invalide",
  "path": "/api/v1/authorization/decisions",
  "traceId": "b7c1-..."
}
```

| Status | Signification | Action cote appelant |
|---|---|---|
| `400` | Requete mal formee / invalide | Corriger la requete ; ne pas retenter a l'identique |
| `401` | JWT absent/invalide/expire | Renouveler le jeton ; verifier `iss`/`aud` |
| `403` | Autorite `security.decision.evaluate` manquante | Verifier les scopes du client |
| `409` | Conflit (routes d'administration, `@Version`) | Relire la ressource avant reecriture |
| `5xx` / timeout | Service indisponible | **Refuser** l'operation protegee (*fail closed*) |

## 5. Regles cote appelant

- **Fail closed** : toute incertitude (timeout, `5xx`, reponse invalide) ⇒ **refuser** l'operation
  protegee. Ne jamais « ouvrir par defaut ».
- **Propager `X-Correlation-Id`** pour relier une requete entrante a sa decision auditee.
- **Contexte minimal et fiable** : n'envoyer que ce qui est necessaire ; un contexte incoherent
  conduit a `DENY` (`INCOHERENT_SCOPE`), jamais a `ALLOW`.
- Un `ALLOW` reste **borne** a l'action et a la ressource demandees.

## 6. Autres API (administration)

Endpoints d'administration (autorites `security.<module>.read` / `.manage`, cf. `README.md` §5) :

| Module | Endpoints |
|---|---|
| Permissions | `POST/GET /api/v1/permissions`, `GET/PUT /api/v1/permissions/{id}`, `POST /api/v1/permissions/{id}/state` |
| Roles | `POST/GET /api/v1/roles`, `GET/PUT /{id}`, `POST /{id}/state`, `GET/POST /{id}/permissions`, `DELETE /{id}/permissions/{permissionCode}` |
| Affectations | `POST/GET /api/v1/assignments`, `GET /effective-rights`, `GET /{id}`, `POST /{id}/state` |
| Politiques | `POST/GET /api/v1/policies`, `GET/PUT /{id}`, `POST /{id}/state` |
| Audit | `GET /api/v1/audit/changes`, `GET /api/v1/audit/decisions` |

Le contrat OpenAPI complet est publie sur `GET /v3/api-docs` (Swagger UI : `/swagger-ui.html`).
