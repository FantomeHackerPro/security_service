# AGENTS.md — Règles non négociables (aspen-security-service)

> Document contractuel de travail. Toute contribution (humaine ou agent) doit respecter ces règles.
> En cas de conflit avec un autre document, appliquer la hiérarchie de `docs/INDEX.md` et consigner le conflit dans `docs/DECISIONS.md`. Ne jamais trancher seul.

## 1. Périmètre et responsabilités
- Security Service **autorise** ; Keycloak **authentifie** ; Identity Service gère profil et statut du compte ; Project Management Service gère organisations, projets et memberships.
- Bases **séparées** (`security_db`). **Aucune FK, aucune jointure, aucune lecture** de `identity_db` / `project_db`. Communication **REST/JSON** uniquement. **Pas de Kafka/RabbitMQ au MVP**.
- Ne rien construire (table, endpoint, permission, dépendance) sans justification PRD ou décision validée dans `DECISIONS.md`.

## 2. Méthode d'incrément (obligatoire)
1. **Plan court** (fichiers, exigences `SEC-*`/`AT-SEC-*`, règles `R#`, décisions requises) → attendre le « go ».
2. **Implémentation** dans l'ordre : entités → migration Flyway → repository → DTO → mapper → interface service → provider → contrôleur → sécurité.
3. **Tests** : unitaires (providers), intégration (repository + contrôleurs via Testcontainers).
4. **Vérification** : build Maven vert, tableau « exigence → code → test », checklist `R#`, Spotless OK.
5. **Documentation** : mise à jour de `INDEX.md` et `DECISIONS.md`, puis récapitulatif.
- **Un incrément à la fois**. Pas de module hors périmètre, pas de refactoring non demandé.

## 3. Architecture (résumé opérationnel — détails `INDEX.md` §R1–R7)
- Un **module = un package** (minuscules, singulier) : `entities/`, `repository/`, `dtos/{request,response}/`, `controllers/api/`, `mapper/`, `services/`, `services/providers/`.
- Flux strict : `Controller → Service (interface) → ServiceProvider → Repository/Mapper`. Contrôleur **fin**, jamais d'entité ni de repository. Injection par constructeur. DTO en `record` quand possible.
- Un module n'appelle **jamais** le repository d'un autre module (passer par son interface `Service`). Aucune dépendance circulaire.

## 4. Autorisation (cœur métier)
- **Refus par défaut** : action inconnue, demande invalide/incomplète, portée incohérente, ressource inconnue → **jamais `ALLOW`**.
- Un refus métier est un **résultat `DENY`** avec `reasonCode` stable — **pas** une erreur HTTP. Une erreur technique, une requête mal formée ou une dépendance indisponible n'est **jamais** interprétée comme `ALLOW`.
- `actorId` libre ≠ preuve d'identité : cohérence **acteur ↔ contexte ↔ service appelant** obligatoire.
- Isolation stricte entre organisations et entre projets. Un `ALLOW` ne vaut que pour l'action et la ressource demandées.
- Anti-escalade : un admin ne délègue pas ce qu'il ne possède pas. Owner-only non transférable par délégation ordinaire.
- Pas de suppression physique de rôles/permissions référencés : **désactivation/archivage**.

## 5. Sécurité technique
- JWT validé **localement** (signature, `iss`, `aud`, `exp`, refus `none`). Resource Server OAuth2.
- **Exclus** (cf. `DEC-ARB-01`) : `jjwt`, génération de JWT, refresh tokens en base, `BCrypt`, `UserDetailsService`, filtre JWT maison, endpoints `/api/auth/*`, `enum Role`.
- Rôles et permissions sont des **données** en base, jamais un enum faisant autorité (`DEC-ARB-02`).
- Ni token, ni en-tête `Authorization`, ni payload complet, ni donnée personnelle superflue dans les **logs** ou l'**audit**.
- Secrets externalisés (variables d'environnement), jamais dans Git/logs.

## 6. Persistance
- Flyway, **une migration par évolution**, jamais réécrire une migration appliquée. `ddl-auto=validate`, `open-in-view=false`.
- UUID, `TIMESTAMPTZ` UTC, `snake_case`, contraintes `NOT NULL`/`UNIQUE`/`CHECK`, index sur colonnes de filtre/jointure/tri, `@Version` (409).
- `@Transactional` **uniquement** sur les providers, transactions courtes, **aucun appel réseau dans une transaction SQL**.

## 7. API et erreurs
- `/api/v1`, JSON, ressources au pluriel, verbes HTTP corrects, pagination/tri/filtrage **bornés côté serveur**.
- DTO distincts création/modification/réponse, `@Valid` partout, OpenAPI à jour, `X-Correlation-Id` propagé.
- Erreurs via `@RestControllerAdvice`, schéma unique `{timestamp, status, code, message, path, traceId}`, codes fonctionnels stables, **aucun détail interne exposé**.
- Idempotence des affectations/révocations.

## 8. Qualité et observabilité
- JUnit 5, Mockito, **Testcontainers PostgreSQL** (jamais de base en mémoire), Spring Security Test, WireMock si besoin, Spotless, JaCoCo (indicateur).
- Logs structurés avec `correlationId`, Actuator liveness/readiness (`show-details: never`), Micrometer (p95/p99 décisions, taux de `DENY`, erreurs).
- Configuration par profil `local`/`test`/`prod` validée au démarrage. `.env` non versionné.
- Conventional Commits. Un test par bug corrigé.

## 9. Fin de chaque réponse
Toujours terminer par : **fait**, **reste à faire**, **décisions attendues de ta part**.
