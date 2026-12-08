# RUNBOOK — Exploitation du Security Service

Guide d'exploitation : demarrage, verification de sante, comportement *fail closed*, gestion des
incidents et **procedure de retention de l'audit** (realisee hors service, cf. `DEC-S7-02`).

## 1. Demarrage et arret

- Port par defaut : `8081` (`SERVER_PORT`). Arret **gracieux** active (`server.shutdown=graceful`).
- Au demarrage : connexion base (`security_db`), application des migrations Flyway `V1..V6`
  puis validation du schema (`ddl-auto=validate`). Un echec de validation empeche le demarrage
  (volontaire : aucune derive de schema tolere).
- Profils : `local`, `test`, `prod`. En `prod`, **toutes** les variables sont obligatoires (aucune
  valeur par defaut) ; un demarrage sans valeur echoue immediatement (`R41`).

## 2. Verification de sante

| Sonde | Endpoint | Attendu |
|---|---|---|
| Liveness / readiness | `GET /actuator/health` | `{"status":"UP"}` |

`/actuator/health` est **public**. Les details sont masques (`show-details: never`). Les sondes
Kubernetes (`liveness`/`readiness`) sont activees (`management.endpoint.health.probes.enabled=true`).

Dependances a surveiller :

- **PostgreSQL** (`security_db`) — indispensable ; en cas d'indisponibilite, les ecritures et
  lectures echouent (pas de mode degrade silencieux).
- **Keycloak** (jeu de cles JWKS) — indispensable a la validation des JWT (`R29`).

## 3. Comportement *fail closed* (SEC-NF-003, R17)

Le service **n'accorde jamais** un acces en cas d'incertitude :

- Toute erreur technique pendant l'evaluation (dependance indisponible, demande mal formee)
  produit un **`DENY`** avec un `reasonCode` stable — jamais une erreur 5xx interpretee comme
  `ALLOW`.
- **Statut du compte** : le cas courant s'appuie sur le claim JWT
  (`security.decision.account-status-claim`). Pour les actions **sensibles** (`criticality`
  `HIGH`/`CRITICAL`), une confirmation aupres d'Identity est requise ; si cette dependance est
  **indisponible**, la reponse est `DENY` (`ACCOUNT_STATUS_UNAVAILABLE`).
- **Etat actuel** : tant que le contrat Identity n'est pas branche (`DEC-ALIGN-01`), le verificateur
  provisoire `FailClosedAccountStatusVerifier` refuse **toujours** les actions sensibles. C'est le
  comportement attendu (sur-refus protegeant l'acces), pas une anomalie.

**Action d'exploitation** : si les actions sensibles sont toutes refusees, verifier
`SECURITY_DECISION_ACCOUNT_STATUS_CLAIM` et l'etat du branchement Identity.

## 4. Observabilite

- **Logs** structures avec `correlationId` (`R38`) : conserver `X-Correlation-Id` pour toute
  investigation (relie une requete entrante a sa decision auditee).
- **Metriques** Micrometer (`R40`, `DEC-S7-01`), exposees en `prod` :
  - `security.decision.latency` (`Timer`, tag `decision`) — latence d'evaluation (surveiller la
    p99, `SEC-NF-002`).
  - `security.decisions` (`Counter`, tags `decision` = `ALLOW`/`DENY`, `reason`) — taux de decision,
    notamment le taux de `DENY` (`SEC-NF-004`).
  - `security.decision.errors` (`Counter`, tag `cause`) — erreurs techniques par cause.
- Activer `metrics` dans `management.endpoints.web.exposure.include` (profil `prod`) pour exposer
  ces series.

## 5. Retention des journaux d'audit (DEC-S7-02, OPEN-SEC-08)

**Principe** : l'audit est **append-only** (`R33`) — le service **ne supprime ni ne purge aucune
ligne**. Les durees de conservation sont des **parametres documentes** :

| Parametre | Defaut | Cible |
|---|---|---|
| `security.audit.retention.change-audit-days` | `1095` (3 ans) | `security_change_audit` |
| `security.audit.retention.decision-audit-days` | `365` (1 an) | `authorization_decision_audit` |

**Procedure de purge (hors service, par l'exploitation)** — a executer avec validation et
tracabilite, jamais depuis l'application :

1. **Sauvegarder** les lignes concernees (export vers un stockage d'archive) avant toute
   suppression : `pg_dump` cible ou `COPY ... TO`.
2. **Verifier** la fenetre a purger par une requete de comptage (aucune suppression par defaut).
3. **Supprimer** uniquement les lignes au-dela de la duree de conservation, par lots, en heures
   creuses :

   ```sql
   -- changements plus anciens que la duree de conservation
   DELETE FROM security_change_audit
   WHERE occurred_at < now() - make_interval(days => :change_retention_days);

   -- decisions plus anciennes que la duree de conservation
   DELETE FROM authorization_decision_audit
   WHERE evaluated_at < now() - make_interval(days => :decision_retention_days);
   ```

   (adapter les noms de colonne a `V1__create_audit_tables.sql` avant execution)
4. **Consigner** l'operation (date, volume, operateur, archive produite).

> Cette procedure n'est **pas** automatisee : son declenchement et sa periodicite relevent de la
> politique de conservation de l'organisation. Aucune tache planifiee ne purge dans le service
> (`DEC-S7-02`).

## 6. Incidents courants

| Symptome | Piste |
|---|---|
| `401` sur toutes les routes protegees | JWT absent/invalide, `SECURITY_JWT_ISSUER_URI` / JWKS injoignable |
| `403` sur une route admin | Autorite manquante (`security.*.read/manage`) dans le JWT |
| Actions sensibles toujours `DENY` (`ACCOUNT_STATUS_UNAVAILABLE`) | Comportement *fail closed* provisoire (Identity non branche) — cf. §3 |
| Demarrage refuse (`Schema validation`) | Schema base divergent des migrations Flyway ; ne jamais modifier une migration appliquee (`R22`) |
| Conflit `409` repete | Modifications concurrentes (`@Version`, `R27`) ; relire la ressource avant reecriture |
