# DECISIONS.md — Journal des decisions (ACTE / PROPOSITION)

> Journal vivant. Statuts : **PROPOSITION** (a valider par le responsable) — **ACTE** (validee, opposable) — **REJETE** — **SUPERSEDE**. Une decision en PROPOSITION ne peut pas etre codee : attendre la validation.
> Rappel (§6 du prompt) : **ne pas trancher seul**. Chaque entree = question, options, recommandation, compromis, statut.

Derniere mise a jour : 2026-12-18 (Etape 0, increments S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10).

---

## A. Arbitrages techniques fondateurs

### DEC-ARB-01 — Usage partiel du doc securite JWT
- **Question** : comment utiliser `DOCUMENTATION_securite_spring_boot.md` alors que Security Service ne fabrique ni ne verifie de mots de passe ?
- **Statut** : PROPOSITION
- **Exclus** : `jjwt`, generation de JWT, refresh tokens en base, `BCrypt`, `UserDetailsService`, filtre JWT maison, endpoints `/api/auth/*`, `enum Role`.
- **Remplacement** : Spring Security OAuth2 Resource Server (verification signature, `iss`, `aud`, `exp`).
- **Conserves** : API stateless, CSRF desactive, `@EnableMethodSecurity` + `@PreAuthorize`, 401/403 JSON (`AuthenticationEntryPoint` / `AccessDeniedHandler`), routes publiques explicites + `anyRequest().authenticated()`, CORS par liste d'origines, secrets hors Git, `@Valid`, zero secret/token dans les logs, tests 401/403.
- **Traçabilite** : PRD §4, `SEC-DEC-005`, `SEC-DEC-006`.
- **Recommandation** : retenir tel quel.

### DEC-ARB-02 — Roles = donnees, jamais un enum faisant autorite
- **Question** : les roles/permissions sont-ils en base ou en enum ?
- **Statut** : PROPOSITION
- **Decision** : roles et permissions vivent en base (`security_role`, `security_permission`, ...). Seuls des enums **techniques** (statuts, portees, decisions ALLOW/DENY) vont dans `enums/`.
- **Recommandation** : retenir tel quel.

### DEC-ARB-03 — Controleurs `controllers/api` uniquement
- **Question** : faut-il des controleurs `web` (vues) ?
- **Statut** : PROPOSITION
- **Decision** : uniquement `controllers/api`, base path `/api/v1`, nommage `<Entite>RestController`. Aucune vue.
- **Recommandation** : retenir tel quel.

### DEC-ARB-04 — Package racine et alignement des versions
- **Question** : quel package racine, et aligner sur Identity Service ?
- **Statut** : ACTE pour la partie package (C1 tranche le 2026-12-08) ; **C2 encore ouvert**.
- **Decision** : **base package conservee `fr.ece.security_service`** (option 1) ; les modules vivent sous `fr.ece.security_service.<module>`. Versions techniques alignees sur Identity Service (meme `spring-boot-starter-parent`, MapStruct, Lombok, Testcontainers, Spotless, JaCoCo) ; ordre annotation processors `lombok → lombok-mapstruct-binding → mapstruct-processor`.
- **Conflit C1 (resolu)** : conserver `fr.ece.security_service` (existant) ; aucune migration de package.
- **Conflit C2 (ouvert)** : le `pom.xml` actuel est en Boot **4.2.0**, non verifie cote Identity (pom Identity non fourni).
- **Compromis** : evite un refactoring non demande ; la revue d'alignement des versions avec Identity reste a faire des reception du pom Identity.

### DEC-ARB-05 — Pas de cache, pas de Redis/Kafka au MVP
- **Question** : faut-il un cache de decisions ou de la messagerie ?
- **Statut** : PROPOSITION
- **Decision** : aucun cache de decisions, aucun Redis/Kafka au MVP tant que `OPEN-SEC-06` n'est pas arbitre. Recommandations cache/asynchrone des bonnes pratiques **suspendues** pour ce service.
- **Recommandation** : retenir tel quel.

### DEC-ARB-06 — Nommage strictement conforme a l'Architecture
- **Statut** : PROPOSITION
- **Decision** : `<Entite>Repository`, `<Entite><Action>Request`, `<Entite>Response`, `<Entite>Mapper`, `<Entite>Service`, `<Entite>ServiceProvider`, `<Entite>RestController`.
- **Recommandation** : retenir tel quel.

---

## B. Alignement de contrat avec Identity Service

### DEC-ALIGN-01 — Cartographie des catalogues de permissions
- **Question** : le PRD propose une notation pointee (`identity.read`, `account.manage`, `security.role.manage`…) et `POST /api/v1/authorization/decisions`, alors qu'Identity utilise deja `USER_CREATE`, `USER_READ`, `ACCOUNT_OPERATION_*`, `SESSION_*`, `PREFERENCES_*`, `PROFESSIONAL_*`, `CERTIFICATION_VERIFY`, `STORAGE_*`, `DIRECTORY_*`.
- **Statut** : PROPOSITION — **BLOQUE** : le contrat `docs/contrats/security-service.md` (cote Identity) est **absent du depot**.
- **A produire (des reception)** : cartographie des deux catalogues, convention unique de nommage, version du contrat, plan de migration cote Identity (changement du client REST et des WireMock uniquement).
- **Contrainte** : ne pas casser le contrat existant sans validation.
- **Action requise** : fournir le contrat Identity.

---

## C. Points ouverts a arbitrer

Format : question / options / recommandation / compromis / statut.

### OPEN-SEC-01 — Matrice complete roles/permissions par domaine
- **Statut** : ACTE (valide le 2026-12-08) — option **3** retenue : seed minimal + extension progressive.
- **Decision** : demarrer sur le catalogue derive du PRD §10, marquer les entrees a affiner, gouverner le versionnement (`SEC-F-019`). Pas de matrice complete exigee avant S2 ; les revisions ulterieures passent par de nouvelles migrations/versions.
- **Options ecartees** : (1) seed minimal fige ; (2) matrice complete co-construite avant tout (bloquante).
- **Debloque** : S2 (`permission`), S3 (`role`).
- **Compromis** : debloque S2/S3 rapidement, au prix de revisions ulterieures du catalogue.

### OPEN-SEC-02 — Permissions strictement Owner-only et regles de delegation
- **Statut** : ACTE (valide le 2026-12-08) — option **3** retenue : marquage en base + delegation configurable.
- **Decision** : le caractere Owner-only devient une **donnee** (`owner_only` sur `security_permission`, coherent `DEC-ARB-02`), alimente par la liste deduite du PRD §11 a titre provisoire ; les regles de delegation sont explicites et configurables (`SEC-F-009/010/016`).
- **Options ecartees** : (1) liste en dur ; (2) liste definitive co-signee Owner + PM (bloquante).
- **Debloque** : seed de S2 ; S4 (`assignment`).
- **Impact C6** : la permission directe `subject_permission_assignment` **n'est pas activee au MVP** (tranche le 2026-12-08, cf. C6) ; la table reste une extension modelisee (PRD §14) non exposee, en attente des regles de gouvernance (S6 policy).

### OPEN-SEC-03 — Source du statut actif du compte
- **Statut** : ACTE (valide le 2026-12-08) — option **3** retenue : strategie combinee.
- **Decision** : le statut actif/non actif provient d'abord d'un **claim fiable du JWT** valide (`account_status` ou equivalent) ; pour les **actions sensibles** (`criticality` `HIGH`/`CRITICAL` du catalogue), un **controle aupres d'Identity** est effectue via une interface `integration/identity` (timeouts bornes, fail-closed, aucun cycle de dependance, PRD §20). Toute indisponibilite d'Identity sur une action sensible → jamais `ALLOW` (`SEC-F-021`, `SEC-NF-003`).
- **Implementation S5** : le claim JWT est lu ; la dependance Identity est **isolee derriere une interface** provisionnee (implementation par defaut fail-closed en l'absence d'URL configuree) afin de ne pas bloquer S5 ; le client HTTP reel sera branche des reception du contrat Identity (`DEC-ALIGN-01`).
- **Options ecartees** : (1) claim seul (insuffisant pour les actions sensibles) ; (2) appel systematique (latence sur le chemin critique).
- **Compromis** : (3) ajoute une dependance reseau uniquement pour les actions sensibles ; le claim couvre le cas courant.

### DEC-ALIGN-01 (volet S5) — Codes d'action et contrat de decision Identity
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : codes PRD + point d'adaptation.
- **Decision** : S5 est implemente sur le **catalogue de codes PRD** (notation pointee, deja seede en `V3`) ; le champ `action` de la requete de decision est traite comme une chaine resolue dans le catalogue (`PermissionService.findByCode`). Un **point d'adaptation** (mapping code Identity ↔ code PRD) sera ajoute quand `docs/contrats/security-service.md` sera fourni ; aucune rupture du contrat Identity sans validation.
- **Reste a produire (des reception du contrat)** : cartographie des deux catalogues, convention unique, version de contrat, plan de migration WireMock cote Identity.
- **Options ecartees** : (2) adopter directement `USER_CREATE`/`USER_READ`/… (exige le contrat absent) ; (3) bloquer S5.
- **Conflit C3/C4** : partiellement resolu — le service expose la route PRD `POST /api/v1/authorization/decisions` ; l'alignement des noms de codes reste dependant du contrat Identity.

### OPEN-SEC-04 — Contrat de contexte entre PM Service et Security Service
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : contexte minimal fourni par le metier.
- **Decision** : le service metier fournit un contexte **minimal et fiable** (`scopeType`/`scopeId`, `resourceType`/`resourceId`, attributs strictement necessaires). Security Service **ne lit jamais** `project_db` et **ne verifie rien** aupres de PM au MVP ; un contexte incoherent/incomplet conduit a `DENY` (jamais `ALLOW`), sans hypothese (`R16`, §16).
- **Options ecartees** : (2) verification systematique aupres de PM ; (3) mixte borne (exige de figer les sources de verite et ajoute une dependance reseau).
- **Compromis** : (1) limite le couplage et la latence ; rejette la responsabilite de fiabilite sur le service appelant authentifie.

### OPEN-SEC-06 — Politique de cache et invalidation
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : aucun cache au MVP.
- **Decision** : aucune mise en cache des decisions ni des droits effectifs ; `DEC-ARB-05` confirme. Une revocation prend effet immediatement (`AT-SEC-005`). A revisiter uniquement si `SEC-NF-002` l'exige (avec TTL + invalidation).
- **Options ecartees** : (2) cache court + invalidation ; (3) cache par action.
- **Compromis** : maximise la coherence apres revocation ; impacte la latence des lectures repetees (mesuree en S7).

### OPEN-SEC-07 — Authentification interservices (clients, scopes, audiences)
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : un client par service, audience dediee.
- **Decision** : un client OAuth2 **Client Credentials par service consommateur**, audience dediee `security-service`, scopes minimaux. Le `clientService` est **derive du JWT** (claim `azp`/`client_id`) et **jamais du corps** de la requete ; un client inconnu est rejete (`AT-SEC-009`, `SEC-F-022`, `R30/R31`, `R18`). Les valeurs exactes d'`iss`/`aud` restent externalisees (`security.jwt.*`).
- **Options ecartees** : (2) un client par couple (service, usage) ; (3) audience partagee ASPEN ; (4) `clientService` fourni par le corps (proscrit).
- **Conflit C8 (resolu)** : `clientService` provient du JWT.
- **Action requise (exploitation)** : provisionner les audiences/clients exacts dans Keycloak (realm `aspen`) ; le code reste parametrable.

### OPEN-SEC-05 — Modele exact des portees et priorite global/org/projet
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : portee unique par affectation, resolution par specificite (projet > organisation > plateforme).
- **Decision** : une affectation porte **une** portee (`PLATFORM`/`ORGANIZATION`/`PROJECT`) ; `scope_id` est nul pour `PLATFORM`, obligatoire sinon. Les droits effectifs d'un acteur pour une portee cible = union des affectations `PLATFORM` (globales) et des affectations de portee strictement identique a la cible. A l'evaluation (S5), la specificite tranche les conflits. Extensible vers (3) en S6.
- **Options ecartees** : (2) portees cumulables avec priorite configurable ; (3) modele de politique arbitrant les conflits au MVP.
- **Debloque** : S4 (`assignment`), S5 (`decision`), S6 (`policy`).
- **Compromis** : deterministe et testable (`AT-SEC-005`), mais la hierarchie porte↔projet (ex. org d'un projet) etant une reference externe non connue, la seule portee « plus large » reconnue au MVP est `PLATFORM`.

### OPEN-SEC-08 — Duree de conservation des journaux
- **Statut** : ACTE (valide le 2026-12-08) — option **2** retenue.
- **Decision** : duree par type (changements d'une part, decisions d'autre part), **parametrable par profil** via `security.audit.retention.change-audit-days` et `security.audit.retention.decision-audit-days` (voir `AuditRetentionProperties`).
- **Options ecartees** : (1) duree par defaut unique ; (3) duree reglementaire imposee.
- **Compromis** : debloque S1 ; l'enforcement (purge/archivage automatique) **arbitre en S7** → `DEC-S7-02` (aucune purge automatique, audit append-only preserve).

### OPEN-SEC-09 — Separation des taches / double validation
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : aucune double validation au MVP.
- **Decision** : les operations d'affectation/revocation ne requierent qu'une seule autorisation (`security.assignment.manage`) ; l'extension « validation configurable par permission » (option 3) reste modelisable ulterieurement sans changer le schema.
- **Options ecartees** : (2) double validation des operations Owner-only ; (3) validation configurable par permission.
- **Debloque** : S4 (`assignment`).
- **Compromis** : simplifie S4 ; a revisiter si une exigence de separation des taches apparait.

### OPEN-SEC-10 — Interface d'administration
- **Statut** : PROPOSITION — **S7, non bloquant MVP**
- **Options** : (1) API seulement (MVP) ; (2) interface dediee ; (3) integration a l'interface ASPEN existante.
- **Recommandation** : (1) au MVP ; les API suffisent a realiser (2)/(3) ensuite.
- **Compromis** : decale l'UI ; n'affecte pas les increments S0–S6.

### SEC-F-010 — Protection Owner (decision S4)
- **Question** : comment materialiser la protection des droits Owner-only (SEC-F-010, `AT-SEC-006`) sans lire Identity/PM ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : `owner_only` en base.
- **Decision** : un acteur ne peut affecter/retirer une affectation de role que si **toutes** les permissions du role sont incluses dans ses **droits effectifs** a la portee visee (regle de sous-ensemble). Les permissions `owner_only` (marquees depuis S2) ne sortent donc que d'un acteur qui les detient deja lui-meme ; aucune lecture Identity/PM, coherent `DEC-ARB-02` et `OPEN-SEC-02`.
- **Options ecartees** : (2) identification externe de l'Owner (dependance reseau, `OPEN-SEC-04`) ; (3) report au module `policy` (S6).
- **Debloque** : S4 (`assignment`).
- **Compromis** : la regle de sous-ensemble couvre a la fois anti-escalade (`SEC-F-016`) et protection Owner (`SEC-F-010`) ; elle suppose que le provisionnement initial des droits d'un administrateur est realise par un acteur disposant deja des droits (amorcage hors API, cf. tests d'integration).

### DEC-POLICY-01 — Modele de definition d'une politique (S6)
- **Question** : que stocke exactement une politique (`SEC-F-020`) ? Le PRD §8/§14 reste generique (« definition, etat, version, priorite, portee »).
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **definition opaque + metadonnees**.
- **Decision** : le contenu de la regle est stocke **tel quel** (texte/JSON, colonne `definition`), **non interprete** au MVP. Seules les **metadonnees** sont structurees : `code` unique, `name`, `description`, `state`, `priority`, `scope_type`/`scope_id`, dates/auteur. Coherent avec PRD §7 (« evolution progressive vers des politiques plus fines sans imposer un moteur complexe au MVP »).
- **Options ecartees** : (2) champs structures normalises sujet/action/ressource/conditions (suppose un modele de regle non defini par le PRD) ; (3) metadonnees seules (aucun contenu).
- **Compromis** : debloque l'administration sans figer un moteur d'evaluation ; la structure de regle restera a concevoir (avec migration) lors du branchement du moteur.

### DEC-POLICY-02 — S6 = administration seule (pas de consommation par la decision)
- **Question** : la politique modifie-t-elle la decision d'autorisation des S6 ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **administration seule**.
- **Decision** : S6 livre le CRUD + activation/desactivation + versionnement des politiques (`SEC-F-020`, `SEC-F-019`). Le module `decision` **n'evalue aucune politique** et ne renseigne pas `policyVersion` en S6 (`SEC-F-008/017` restent partiellement couverts). Le branchement du moteur d'evaluation est reporte (S7 ou increment dedie), une fois le modele de regle fige.
- **Options ecartees** : (2) brancher `policyVersion` des S6 (elargit le perimetre au-dela de « activation/versionnement » et impose un modele d'evaluation).
- **Compromis** : perimetre S6 minimal et deterministe ; `policyVersion` reste `null` cote reponse de decision.

### DEC-POLICY-03 — Portee et priorite d'une politique
- **Question** : quel modele de portee/priorite pour une politique (`OPEN-SEC-05`, extensible en S6) ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **reutiliser `ScopeType` + `priority`, sans arbitrage**.
- **Decision** : une politique porte une portee unique `PLATFORM`/`ORGANIZATION`/`PROJECT` (`scope_id` nul si `PLATFORM`, obligatoire sinon, coherence identique S4/S5) et une `priority` entiere. **Aucun arbitrage de conflit** n'est implemente au MVP (aucune evaluation de politique). L'arbitrage (option 3 d'`OPEN-SEC-05`) reste differe au branchement du moteur.
- **Options ecartees** : (2) introduire l'arbitrage de priorite des S6 (exige un moteur de selection).
- **Compromis** : schema pret pour un futur moteur ; la resolution de conflits n'est pas prouvee avant son implementation.

### DEC-POLICY-04 — Semantique du versionnement d'une politique
- **Question** : « versionner » une politique (`SEC-F-019/020`, champ `version` du PRD §14) implique-t-il un historique complet ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **versionnement leger**.
- **Decision** : comme `role`/`permission`, `AuthorizationPolicy` porte `@Version` (optimiste, conflit → 409) + `created_at`/`updated_at` + auteur. Chaque modification est tracee dans `security_change_audit` (`AuditTargetType.POLICY`, avant/apres). Aucune suppression physique (R21) : `state` `DRAFT`/`ACTIVE`/`INACTIVE`.
- **Options ecartees** : (2) historique de versions complet (table de snapshots), non exige explicitement par le PRD.
- **Compromis** : conforme aux modules existants (S2/S3) ; l'historique fin reste accessible via l'audit.

### DEC-S7-01 — Perimetre des metriques (SEC-NF-002/006, R40)
- **Question** : quelle surface d'observabilite instrumenter en S7 ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **decision seule**.
- **Decision** : instrumenter uniquement `AuthorizationDecisionServiceProvider` : `Timer` de latence (`security.decision.latency`, tag `decision`), `Counter` par issue (`security.decisions`, tags `decision` = `ALLOW`/`DENY` et `reason` = valeur du `DecisionReasonCode`) et `Counter` d'erreurs techniques (`security.decision.errors`, tag `cause`). Cible exacte du PRD §15 (latence, taux de refus, erreurs). Exposition via Actuator/Micrometer (`management.endpoints.web.exposure.include`).
- **Options ecartees** : (2) metriques des modules d'administration (permission/role/assignment/policy) ; (3) metriques completes HTTP/JPA + metier (redondance Actuator, cardinalite).
- **Compromis** : couvre l'exigence de performance/observabilite des decisions sans bruiter les modules d'administration ; extensible ulterieurement.

### DEC-S7-02 — Enforcement de la retention d'audit (OPEN-SEC-08)
- **Question** : quel traitement automatique des journaux d'audit au-dela de la duree de conservation (differe a S7) ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **aucune purge automatique**.
- **Decision** : la retention reste un **parametre documente** (`security.audit.retention.*`, deja en place) ; la purge/archivage est realisee **hors service** par l'exploitation (procedure decrite dans `docs/RUNBOOK.md`). Aucun job ne supprime de lignes : l'audit demeure **append-only** (R33).
- **Options ecartees** : (2) purge planifiee `@Scheduled` (viole l'append-only R33 et detruit des preuves) ; (3) archivage automatique avant purge (dependance de stockage non prevue au PRD).
- **Compromis** : preserve l'integrite de l'audit (SEC-NF-008) ; l'automatisation reste possible une fois un stockage d'archive arbitre.

### DEC-S7-03 — Perimetre des tests de non-regression (AT-SEC-016, DoD §23)
- **Question** : quels tests de non-regression ajouter au durcissement ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **isolation croisee**.
- **Decision** : ajouter des tests d'integration Testcontainers prouvant qu'un acteur porteur d'un droit dans une portee (`ORGANIZATION`/`PROJECT`) n'obtient **pas** `ALLOW` pour une **autre** portee de meme type (SEC-F-011/012 ; DoD « portees testees contre les acces croises »).
- **Options ecartees** : (2) +test explicite de conflit `@Version` → 409 ; (3) +test dedie du fail-closed Identity.
- **Compromis** : repond directement au DoD sans dupliquer les tests deja presents (conflit optimiste et fail-closed sont couverts par les tests S1–S6 existants).

### DEC-S7-04 — Perimetre S7 : pas de moteur d'evaluation des politiques
- **Question** : S7 branche-t-il le moteur d'evaluation des politiques (DEC-POLICY-02) ?
- **Statut** : ACTE (valide le 2026-12-08) — option **1** retenue : **non, increment separe**.
- **Decision** : S7 reste strictement un increment de **durcissement** (metriques, OpenAPI, guide d'integration, README, runbook, tests de non-regression). Le branchement de l'evaluation des politiques dans `decision` (alimentation de `policyVersion`) est reporte a un increment dedie (S8) une fois un modele de regle fige. `policyVersion` reste `null`.
- **Options ecartees** : (2) inclure le moteur en S7 (depasse le perimetre « durcissement » du prompt, exige un modele de regle non defini).
- **Compromis** : S7 garde un perimetre maitrise ; la couverture partielle de `SEC-F-008/017` est documentee.

### DEC-S8-01 — Modele de regle d'une politique (DEC-POLICY-01, branchement S8)
- **Question** : que contient exactement `definition` une fois le moteur branche (`SEC-F-008`) ? `DEC-POLICY-01` avait laisse la regle **opaque** en attendant ce moment.
- **Statut** : ACTE (valide le 2026-12-09) — option **1** retenue : **JSON structure versionne**.
- **Decision** : `definition` devient un **JSON typé** : `{ schemaVersion, effect, actions[], conditions[] }`. `schemaVersion` doit valoir `1` (seule version supportee). `effect` = `ALLOW`/`DENY`. `actions` = liste de codes d'action (vide/absent = toutes les actions). `conditions` = liste de predicats sur le `context` de la requete, tous requis (ET), operateurs de base : `equals`/`notEquals` (valeur unique) et `in`/`notIn` (liste de valeurs), comparaison textuelle, **cle absente = condition non satisfaite**. Le JSON est **valide a l'ecriture** (creation/modification d'une politique) : toute definition non vide invalide → `400` (`InvalidRequestException`). Une `definition` nulle/vide reste autorisee et rend la politique **inerte** (aucune restriction). Aucune migration : la regle reste dans la colonne `definition` existante.
- **Options ecartees** : (2) colonnes/tables dediees (migration lourde, DTO d'administration elargis) ; (3) rester opaque sans conditions (ne couvre pas les « conditions contextuelles » de `SEC-F-008`).
- **Compromis** : couvre `SEC-F-008` sans figer de DSL ni alourdir le schema ; la validation a l'ecriture garantit que le moteur ne lit que des regles conformes.

### DEC-S8-02 — Effet d'une politique sur la decision (restriction seule)
- **Question** : une politique `ACTIVE` peut-elle **accorder** un droit, ou seulement **restreindre** ?
- **Statut** : ACTE (valide le 2026-12-09) — option **1** retenue : **restriction seule / deny-overrides**.
- **Decision** : une politique ne peut **jamais** accorder un droit que le RBAC (permissions/affectations) ne donne pas. Le RBAC reste la condition **necessaire** ; les politiques ne peuvent que le **restreindre**. Concretement : si au moins une politique applicable **correspond** avec `effect = DENY` → `DENY` (`reasonCode = POLICY_DENIED`) ; sinon la decision reste celle du RBAC. Une politique `effect = ALLOW` qui correspond **n'accorde rien** : elle est enregistree (explicabilite / `policyVersion`) mais ne modifie pas le resultat. Coherent avec `R16/R19/R20` (refus par defaut, isolation, anti-escalade).
- **Options ecartees** : (2) octroi possible hors RBAC (permissif, affaiblit le fail-closed et l'anti-escalade) ; (3) purement consultative (ne satisfait pas `SEC-F-008`).
- **Compromis** : preserve l'invariant « un `ALLOW` n'existe que si le RBAC l'accorde » ; une politique `ALLOW` n'a d'effet que documentaire tant que l'octroi reste hors perimetre.

### DEC-S8-03 — Arbitrage de conflit entre politiques (`OPEN-SEC-05` option 3)
- **Question** : comment ordonner/arbitrer plusieurs politiques applicables ?
- **Statut** : ACTE (valide le 2026-12-09) — option **1** retenue : **specificite puis priorite, deny-overrides**.
- **Decision** : les politiques applicables (etat `ACTIVE` ; portee `PLATFORM` ou identique a la cible) sont ordonnees par **specificite decroissante** (`PROJECT` > `ORGANIZATION` > `PLATFORM`), puis `priority` **decroissante**, puis `code` croissant (deterministe). Cette liste ordonnee sert a la **canonisation** de `policyVersion` et a l'explicabilite ; le **resultat** reste regi par **deny-overrides** (`DEC-S8-02`) : un `DENY` correspondant l'emporte quel que soit l'ordre.
- **Options ecartees** : (2) priorite seule (ignore la specificite de portee) ; (3) `updated_at` le plus recent (non deterministe sous modifications concurrentes).
- **Compromis** : deterministe et testable ; la resolution « premiere politique decisive » reste cosmetique tant que `deny-overrides` gouverne l'issue.

### DEC-S8-04 — Semantique de `policyVersion` (PRD §9.2, VARCHAR(32))
- **Question** : quelle valeur exposer dans `policyVersion` (aucune en S6/S7 : `null`) ?
- **Statut** : ACTE (valide le 2026-12-09) — option **1** retenue : **empreinte stable ≤32**.
- **Decision** : `policyVersion` = **empreinte deterministe** de l'ensemble des politiques **correspondantes** (`code@version`, ordonnees selon `DEC-S8-03`). Si la concatenation tient en ≤32 caracteres, elle est exposee telle quelle ; sinon `SHA-256` hexadecimal tronque a 32 caracteres. Aucune politique correspondante → `policyVersion = null` (comportement S6/S7 preserve). La valeur est aussi ecrite dans `authorization_decision_audit.policy_version` (`VARCHAR(32)`, `V1`) — aucune migration.
- **Options ecartees** : (2) `@Version` maximal seul (ne distingue pas les politiques retenues) ; (3) `code` de la politique decisive (perd l'information en cas de combinaison).
- **Compromis** : permet de verifier a posteriori quelles politiques ont concouru, dans la limite de 32 caracteres et sans stocker la regle dans l'audit.

### DEC-S9-01 — Consultation des sessions Keycloak de l'utilisateur courant (SEC-S01)
- **Question** : comment exposer la consultation des sessions Keycloak d'un utilisateur (PRD `SEC-S01`) sans dupliquer un modele de session cote Security ?
- **Statut** : ACTE (valide le 2026-12-18) — option **1** retenue : **proxy lecture Keycloak Admin REST, aucune persistance**.
- **Decision** : le perimetre des sessions est lu **a la demande** via l'API d'administration Keycloak, `GET /admin/realms/{realm}/users/{id}/sessions`, expose via `GET /api/v1/security/sessions`. Un **client technique dedie** (`client_credentials`, habilite `manage-users` sur le realm) authentifie l'appel ; le sujet cible est **toujours** `sub` du token valide courant (`JwtClaimMapping.subject`), jamais un identifiant fourni par l'appelant (`R15`/`R18`). **Aucune table, aucune entite, aucun cache local** : conforme au PRD §4 (« ne creer aucune table pour des JWT, mots de passe ou sessions Keycloak par defaut »).
- **Options ecartees** : (2) projeter les sessions en base Security (nouvelle entite + synchronisation, hors justification PRD §4) ; (3) lire les sessions du voisin Identity (couplage non prevu, `OPEN-SEC-04`).
- **Compromis** : aucun etat local a maintenir, mais chaque consultation depend de la disponibilite de Keycloak Admin (voir `DEC-S9-03`).

### DEC-S9-02 — Deconnexion contextualisee (SEC-S01, SEC-R06)
- **Question** : que realise la deconnexion, et que promet-elle ?
- **Statut** : ACTE (valide le 2026-12-18) — option **1** retenue : **logout Keycloak du sujet courant, sans fausse promesse de revocation immediate**.
- **Decision** : `DELETE /api/v1/security/sessions` invoque `POST /admin/realms/{realm}/users/{id}/logout` sur le **sujet du token courant** (jamais un tiers ; aucun parametre d'identite accepte du corps). La reponse `204` signifie « demande de deconnexion transmise a l'autorite », **pas** « tous les JWT deja emis sont invalides » : conformement a `SEC-R06`, aucune revocation immediate n'est promise (les access tokens en circulation restent valides jusqu'a expiration). Le perimetre est l'utilisateur appelant uniquement (pas de deconnexion d'autrui, pas de session ciblee individuellement au MVP).
- **Options ecartees** : (2) invalidation serveur des tokens deja emis (hors capacite d'un service stateless, exigerait une denylist) ; (3) deconnexion d'un tiers par un administrateur (hors perimetre `SEC-S01`, jamais sollicitee par `actorId` du corps).
- **Compromis** : operation conforme a l'OIDC natif et journalisable ; l'utilisateur est informe d'un effet differe sur les tokens deja distribues.

### DEC-S9-03 — Indisponibilite de Keycloak Admin (SEC-R03, R17)
- **Question** : que retourner si Keycloak Admin est indisponible ou mal configure lors d'une consultation/deconnexion de sessions ?
- **Statut** : ACTE (valide le 2026-12-18) — option **1** retenue : **503 fail-closed, aucun repli**.
- **Decision** : toute indisponibilite (erreur reseau, `5xx`, configuration incomplete `security.keycloak.admin.*`) produit `SessionUnavailableException` → **`503 SERVICE_UNAVAILABLE`** (`code` stable) via `GlobalExceptionHandler`. Aucun cache ni repli local ne masque l'indisponibilite : la donnee de session provient exclusivement de l'autorite (`SEC-R03`). Conformement a `R17`, l'indisponibilite n'est **ni** interpretee comme un succes **ni** presentee comme une liste vide — l'appelant doit pouvoir distinguer « aucune session » de « autorite indisponible ». Timeouts bornes (`connect-timeout` `PT2S`, `read-timeout` `PT5S`, `R43`) et renouvellement unique du jeton admin sur `401`.
- **Options ecartees** : (2) retourner une liste vide en cas d'indisponibilite (ambigu, viole la lisibilite « vide ≠ indisponible ») ; (3) cache local des sessions (donnee d'autorite => risque d'affichage obsolete, contraire a `SEC-R03`).
- **Compromis** : disponibilite dependante de Keycloak Admin (assume, `SEC-NF-003`/fail-closed) ; en echange, aucune decision de securite n'est prise sur une donnee de session perimee.

### DEC-S10-01 — Indicateurs agreges de securite (SEC-C01, SEC-NF-006)
- **Question** : comment exposer un instantane de la posture de securite (volumes de gouvernance et repartition des decisions) sans introduire de nouvelle table, de moteur ni de lecture transverse des repositories ?
- **Statut** : ACTE (valide le 2026-12-18) — option **1** retenue : **agregation en lecture seule via les interfaces `Service` des modules, sans persistance propre**.
- **Decision** : `GET /api/v1/security/indicators` renvoie un instantane en lecture seule (`SecurityIndicatorsResponse`) : comptages par etat de `permissions`/`roles`/`assignments` et par etat des `policies`, plus la repartition `ALLOW`/`DENY` des decisions journalisees. Le provider agrege **exclusivement** via les interfaces `Service` de chaque module (`permission`, `role`, `assignment`, `policy`, `audit`) — **jamais** leurs repositories (`R5`) — et n'introduit **aucune entite, migration ni repository** (`indicator/` = package sans `entities/` ni `repository/`). Les volumes reutilisent la pagination bornee existante (page de taille 1, `R9`) sans charger ni exposer les lignes ; le comptage des decisions reutilise l'audit existant (`AuditService.countDecisions(Decision)`, ajoute pour l'occasion). Acces **non anonyme** reserve a l'autorite transverse `security.audit.read` (`@PreAuthorize`, `R31`/`SEC-R08`). Aucune donnee sensible (ni acteur, ni secret, ni token, `R33`). Realise le volet « dashboard/indicateurs de securite » de `SEC-C01` (Could, traite apres stabilite des Must/Should) et sert `SEC-NF-006` (indicateurs de refus).
- **Options ecartees** : (2) compter via des requetes JPQL `count` exposees par chaque module (elargirait inutilement le contrat des `Service` existants ; la pagination bornee suffit au volume MVP) ; (3) agreger directement dans un nouveau repository transverse d'`indicator` (violerait `R5` et `R1`).
- **Compromis** : simplicite et alignement strict sur `R5`/`R1` (aucune persistance, aucun contrat de module elargi) ; en echange, plusieurs comptages bornes sont executes a la demande (cout acceptable au volume MVP, non cache conformement a `OPEN-SEC-06`).

---

## D. Contradictions ouvertes (rappel `INDEX.md` §7)

| # | Sujet | Bloque |
|---|---|---|
| C1 | package racine `fr.ece.security_service` vs `security_service` | **resolu** 2026-12-08 : `fr.ece.security_service` conserve |
| C2 | Boot 4.2.0 / artifactId `security-service` vs alignement Identity | `DEC-ARB-04` |
| C3 | nommage codes permission PRD vs Identity | **partiellement resolu** 2026-12-08 : codes PRD retenus, point d'adaptation prevu (`DEC-ALIGN-01`) |
| C4 | route de decision PRD vs contrat Identity | **resolu** 2026-12-08 : route PRD `POST /api/v1/authorization/decisions` exposee |
| C5 | modules Testcontainers (nommage Boot 4) | **resolu** 2026-12-08 : `testcontainers-postgresql` / `testcontainers-junit-jupiter` |
| C6 | permission directe au MVP | **resolu** 2026-12-08 : non activee au MVP (extension modelisee, S6) |
| C7 | `requestId` vs `correlationId` | **resolu** 2026-12-08 : un seul champ `correlationId` (propagation `X-Correlation-Id`, OpenAPI S5) |
| C8 | origine de `clientService` | **resolu** 2026-12-08 : derive du JWT (`OPEN-SEC-07`) |
| C9 | prefixe de table `security_` | **resolu** 2026-12-08 : prefixe `security_` confirme |
| C10 | exclusions du doc securite JWT | `DEC-ARB-01` |

---

## E. Realise (increments livres)

### S0 — Socle (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (9 tests, 0 echec, 0 ignore, Spotless OK, JaCoCo OK).
- **Livre** : `configs/` (`CorrelationIdFilter`, `ApiErrorResponse`, `GlobalExceptionHandler`, `CorsProperties`, `OpenApiConfig`) ; `configs/security/` (`SecurityConfig`, `JwtConfig` + `JwtProperties`, `RestAuthenticationEntryPoint`, `RestAccessDeniedHandler`, `SecurityErrorResponseWriter`) ; `application.yaml` + profils `local`/`test`/`prod` ; `db/migration/` ; tests d'integration (Testcontainers PostgreSQL) + tests unitaires.
- **Rien trance par le code** : les valeurs exactes d'`iss`/`aud` restent externalisees (`security.jwt.*`), donc `OPEN-SEC-07` demeure **PROPOSITION**.
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - `google-java-format` fige a **1.27.0** : la version par defaut de Spotless 2.44.5 echoue sur JDK 25 (`NoSuchMethodError` sur l'API interne de `javac`).
  - Dependances de test ajoutees : `spring-boot-starter-webmvc-test` (`@AutoConfigureMockMvc` deplace en Boot 4) et `spring-security-test`.
  - `JwtDecoder` defini explicitement (`JwtConfig`) : signature (`jwk-set-uri`), `iss`, `aud`, `exp`, sans decouverte reseau au demarrage.
- **En attente** : `C1` (package racine), `OPEN-SEC-07` (audiences/`iss` exacts), contrat Identity (`DEC-ALIGN-01`).

### S1 — `audit` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**21 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK).
- **Livre** : `enums/` (`Decision`, `ScopeType`) ; `audit/entities/` (`SecurityChangeAudit`, `AuthorizationDecisionAudit`, `ChangeType`, `AuditTargetType`) ; `audit/repository/` ; `audit/dtos/{request,response}/` (+ `PagedResponse`) ; `audit/mapper/` ; `audit/services/AuditService` ; `audit/services/providers/` (`AuditServiceProvider`, `AuditSanitizer`) ; `audit/controllers/api/AuditRestController` (`GET /api/v1/audit/changes`, `/decisions`) ; `configs/AuditConfig` + `AuditRetentionProperties` ; `V1__create_audit_tables.sql` ; tests `AuditSanitizerTest` (3), `AuditServiceProviderTest` (5), `AuditIntegrationTest` (4).
- **Decisions mobilisees** : `OPEN-SEC-08` (ACTE) → duree par type parametrable (`security.audit.retention.*`) ; `C9` (prefixe `security_` confirme).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **Boot 4 : l'auto-configuration Flyway n'est plus dans `spring-boot-autoconfigure`.** Le seul `flyway-core` ne declenche pas de migration ; il faut ajouter le module **`org.springframework.boot:spring-boot-flyway`**. Sans lui, `ddl-auto=validate` echouait (`Schema validation: missing table [...]`).
  - **`HandlerMethodValidationException`** (Spring Web 7.1) : les `@Min`/`@Max` sur les parametres de requete levent cette exception ; un handler dedie a ete ajoute a `GlobalExceptionHandler` (400 `VALIDATION_ERROR`) pour eviter un 500.
  - **Testcontainers en mode singleton** : le conteneur est demarre une seule fois (initialiseur statique, sans `@Container`) et non arrete par classe ; sinon Spring reutilise un contexte applicatif cache pointant vers un conteneur deja arrete (`CannotGetJdbcConnectionException`). `@Testcontainers(disabledWithoutDocker = true)` reste en place (l'`ExecutionCondition` est independante des champs `@Container`).
- **En attente** : enforcement de la retention (purge/archivage) reporte a S7 ; `OPEN-SEC-07` (audiences/`iss`), contrat Identity, `C2`.

### S2 — `permission` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**36 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK).
- **Livre** : `permission/entities/` (`Permission` + enums `PermissionCriticality`, `PermissionState`) ; `permission/repository/PermissionRepository` ; `permission/dtos/{request,response}/` (`PermissionCreateRequest`, `PermissionUpdateRequest`, `PermissionStateChangeRequest`, `PermissionResponse`) ; `permission/mapper/PermissionMapper` ; `permission/services/PermissionService` ; `permission/services/providers/PermissionServiceProvider` ; `permission/controllers/api/PermissionRestController` (`POST/GET/PUT /api/v1/permissions`, `POST /{id}/state`) ; DTO partage `common/dtos/response/PagedResponse` ; `configs/ResourceNotFoundException`, `configs/DuplicateResourceException` + handlers dans `GlobalExceptionHandler` ; `V2__create_permission_table.sql`, `V3__seed_permissions.sql` ; tests `PermissionServiceProviderTest` (7), `PermissionIntegrationTest` (8).
- **Decisions mobilisees** : `OPEN-SEC-01` (ACTE) → catalogue derive du PRD §10 (seed `V3`) ; `OPEN-SEC-02` (ACTE) → `owner_only` en base, valeurs provisoires deduites du PRD §11.
- **Deplacements** : `PagedResponse` relocalise de `audit/dtos/response/` vers `common/dtos/response/` (DTO desormais partage par plusieurs modules, cf. `DOCUMENTATION_architecture`).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **Jackson 3 (Boot 4)** refuse un corps ou une propriete **primitive** du record (`boolean ownerOnly`) est absente : l'exception `HttpMessageNotReadableException` precede la validation Bean et produce `MALFORMED_REQUEST` (400). Un corps partiellement rempli doit donc inclure les primitives, sinon la `@NotBlank` attendue n'est jamais evaluee. Le test `rejectsInvalidBody` envoie desormais un corps complet mais invalide (code vide) pour cibler `VALIDATION_ERROR`.
  - **`stateOf()` (audit avant/apres)** doit inclure **tous** les champs exposes modifiables, dont `description` ; sinon l'audit `UPDATE` perd l'information avant/apres.
- **En attente** : `C6` (permission directe `subject_permission_assignment` — preambule S4), `OPEN-SEC-07` (audiences/`iss`), contrat Identity (`DEC-ALIGN-01`, `C3` nommage des codes), `C2`.

### S3 — `role` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**57 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v4**, `ddl-auto=validate` OK, 5 repositories JPA.
- **Livre** : `role/entities/` (`Role`, `RolePermission`, enum `RoleState`) ; `role/repository/` (`RoleRepository`, `RolePermissionRepository`) ; `role/dtos/{request,response}/` (`RoleCreateRequest`, `RoleUpdateRequest`, `RoleStateChangeRequest`, `RolePermissionChangeRequest`, `RoleResponse`, `RolePermissionsResponse`) ; `role/mapper/RoleMapper` ; `role/services/RoleService` ; `role/services/providers/RoleServiceProvider` ; `role/controllers/api/RoleRestController` (`POST/GET/PUT /api/v1/roles`, `POST /{id}/state`, `GET/POST/DELETE /{id}/permissions`) ; `V4__create_role_tables.sql` ; tests `RoleServiceProviderTest` (12), `RoleIntegrationTest` (9). Extensions transverses : `PermissionRepository.findByCode`, `PermissionService.findByCode`/`findAllByIds`.
- **Decisions S3 retenues (validees par le responsable le 2026-12-08, options recommandees)** :
  - **Controle des privileges** (`R20`, anti-escalade : un admin ne delegue pas ce qu'il ne possede pas) : **differe a S4/S5**. En S3, `POST/DELETE /{id}/permissions` sont proteges par l'autorite `security.role.manage` uniquement ; le controle « l'acteur possede-t-il la permission qu'il affecte/retire ? » sera implemente avec `assignment` (droits effectifs).
  - **Portee du role** (`OPEN-SEC-05`) : **differe**. `security_role` ne porte aucune colonne de portee en S3 ; le modele de portee (PLATFORM/ORGANIZATION/PROJECT) reste a arbitrer avant S4.
  - **Seed de roles** : **aucun** en S3 (seules les permissions sont seedees, en S2). A revisiter si un jeu de roles par defaut est requis.
  - **Adressage des permissions dans l'API role→permission** : **par code** (`RolePermissionChangeRequest.permissionCode`, path `/{permissionCode}`), resolu via `PermissionService.findByCode` (coherent avec le seed S2 et l'usage `@PreAuthorize('...')`).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - `RoleServiceProvider` depend de `PermissionService` et `AuditService` (interfaces, R5), jamais de leurs repositories ; les codes de permission sont resolus par `findByCode` (404 `ResourceNotFound` si inconnu) et restitues tries par `findAllByIds`.
  - Idempotence `R14` : `grantPermission` sur une liaison existante et `revokePermission` sur une liaison absente retournent l'etat courant sans ecriture ni entree d'audit.
- **En attente** : `C6` (permission directe — preambule S4), `OPEN-SEC-05` (modele de portee — S4/S5/S6), `OPEN-SEC-07` (audiences/`iss`), contrat Identity (`DEC-ALIGN-01`, `C3`), `C2`.

### S4 — `assignment` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**83 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v5**, `ddl-auto=validate` OK.
- **Livre** : `assignment/entities/` (`SubjectRoleAssignment`, enum `AssignmentState`) ; `assignment/repository/SubjectRoleAssignmentRepository` (`findExisting`, `findEffective`, `search`) ; `assignment/dtos/{request,response}/` (`RoleAssignmentCreateRequest`, `AssignmentStateChangeRequest`, `AssignmentResponse`, `SubjectEffectiveRightsResponse`) ; `assignment/mapper/AssignmentMapper` ; `assignment/services/AssignmentService` ; `assignment/services/providers/AssignmentServiceProvider` ; `assignment/controllers/api/AssignmentRestController` (`POST/GET /api/v1/assignments`, `GET /effective-rights`, `GET /{id}`, `POST /{id}/state`) ; `configs/InvalidRequestException` + handler dans `GlobalExceptionHandler` (400 `VALIDATION_ERROR`) ; `V5__create_assignment_tables.sql` ; tests `AssignmentServiceProviderTest` (14), `AssignmentIntegrationTest` (12). Extensions transverses : `RoleService.findByCode`/`findAllByIds`/`findPermissionCodesByRoleIds` (+ `RoleRepository.findByCode`, `RolePermissionRepository.findByRoleIdIn`), toujours via l'interface `RoleService` (R5).
- **Decisions S4 retenues (validees par le responsable le 2026-12-08, options recommandees)** :
  - **`OPEN-SEC-05` (portees)** : **ACTE option 1** — portee unique par affectation ; `scope_id` nul pour `PLATFORM`. Droits effectifs = union des affectations `PLATFORM` et de la portee strictement identique a la cible. Extensible vers l'option 3 en S6.
  - **`OPEN-SEC-09` (separation des taches)** : **ACTE option 1** — aucune double validation ; autorite unique `security.assignment.manage`.
  - **`OPEN-SEC-02` / `C6`** : **ACTE** — permission directe `subject_permission_assignment` **non activee au MVP**.
  - **`SEC-F-010` (protection Owner)** : **ACTE option 1** — regle de sous-ensemble : un acteur ne peut affecter/retirer une affectation que si **toutes** les permissions du role sont incluses dans ses droits effectifs a la portee visee (couvre aussi l'anti-escalade `SEC-F-016`).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **`COALESCE` dans l'unicite** : Postgres traite les `NULL` comme distincts en `UNIQUE` classique ; l'unicite (acteur, role, portee) est donc portee par un **index unique fonctionnel** `(subject_id, role_id, scope_type, COALESCE(scope_id,''))` (R14, SEC-F-018).
  - **Amorcage des droits** : la regle de sous-ensemble rend l'auto-provisionnement impossible via l'API (un acteur sans droits ne peut rien affecter). Le bootstrap des droits d'un administrateur se fait donc hors API ; les tests d'integration l'etablissent par ecriture directe sur le repository (documenté dans `AssignmentIntegrationTest.bootstrapActor`).
  - **Coherence de portee** : `normalizeScopeId` refuse `scope_id` pour `PLATFORM` et l'exige pour `ORGANIZATION`/`PROJECT` (`InvalidRequestException` → 400, `R16`), avant tout appel de resolution de role.
- **En attente** : `OPEN-SEC-03/04/05/06/07` (S5), contrat Identity (`DEC-ALIGN-01`, `C3`), validation en lot (`DEC-ARB-01/03/05/06`).

### S5 — `decision` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**102 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v5** inchange (aucune migration S5), `ddl-auto=validate` OK.
- **Livre** : `enums/DecisionReasonCode` ; `decision/dtos/{request,response}/` (`AuthorizationDecisionRequest`, `AuthorizationDecisionResponse`) ; `decision/services/AuthorizationDecisionService` ; `decision/services/providers/AuthorizationDecisionServiceProvider` ; `decision/controllers/api/AuthorizationDecisionRestController` (`POST /api/v1/authorization/decisions`, autorite `security.decision.evaluate`) ; `integration/identity/` (`AccountStatusVerifier`, `AccountStatusUnavailableException`, `FailClosedAccountStatusVerifier`) ; `configs/DecisionProperties` (enregistre par `SecurityConfig`) ; bloc `security.decision.*` dans `application.yaml` ; tests `AuthorizationDecisionServiceProviderTest` (10), `AuthorizationDecisionIntegrationTest` (9).
- **Decisions S5 retenues (validees par le responsable le 2026-12-08, options recommandees)** :
  - **`OPEN-SEC-03` (statut du compte)** : **ACTE option 3** — claim JWT (`account_status` ou equivalent) pour le cas courant, **controle Identity** pour les actions `criticality` `HIGH`/`CRITICAL`, timeouts bornes, fail-closed ; indisponibilite d'Identity sur action sensible → `DENY` (`ACCOUNT_STATUS_UNAVAILABLE`).
  - **`OPEN-SEC-04` (contexte PM ↔ Security)** : **ACTE option 1** — contexte minimal fourni par le metier, aucune lecture de `project_db`, aucune verification aupres de PM ; contexte incoherent/incomplet → `DENY`.
  - **`OPEN-SEC-06` (cache)** : **ACTE option 1** — aucun cache au MVP ; une revocation prend effet immediatement.
  - **`OPEN-SEC-07` (interservices)** : **ACTE option 1** — un client par service, audience dediee `security-service`, `clientService` derive du JWT (`azp`/`client_id`) jamais du corps.
  - **`DEC-ALIGN-01` (volet S5)** : **ACTE option 1** — codes PRD (notation pointee, `V3`) retenus ; `action` resolue via `PermissionService.findByCode` ; point d'adaptation prevu des reception du contrat Identity.
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **ORDRE d'evaluation deterministe** : coherence de portee → resolution de l'action → statut du compte (claim) → controle Identity (si sensible) → droits effectifs → decision ; tout echec technique (`AccountStatusUnavailableException`) produit `DENY` + `reasonCode` (jamais une erreur 5xx interpretee comme `ALLOW`, `R17`, `SEC-NF-003`).
  - **Dependance Identity isolee et provisoire** : `FailClosedAccountStatusVerifier` (`@Component`) refuse **toujours** tant que le client Identity reel n'est pas branche ; ceci garantit l'absence de `ALLOW` non fonde sur les actions sensibles sans bloquer S5 (branchement des reception de `docs/contrats/security-service.md`).
  - **`clientService` du JWT** : lu dans le claim configure (`security.decision.client-service-claim`, defaut `azp`, repli `client_id`) ; jamais accepte depuis le corps (`OPEN-SEC-07`, `C8`, `R18`).
  - **Audit de la decision** : chaque evaluation journalise `AuthorizationDecisionAudit` via `AuditService.recordDecision` avec `decisionId` serveur et `correlationId` (`MDC`, `X-Correlation-Id`, `R12`/`R38`) ; aucun secret dans l'audit (`R33`).
  - **`correlationId` unique** : le champ `requestId` est abandonne au profit du seul `correlationId` (`C7` resolu).
- **En attente** : contrat Identity (`DEC-ALIGN-01` complet, `C2`, cartographie des codes `C3`), validation en lot (`DEC-ARB-01/03/05/06`), `OPEN-SEC-10` (S7).

### S6 — `policy` (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**123 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v6**, `ddl-auto=validate` OK.
- **Livre** : `policy/entities/` (`AuthorizationPolicy`, enum `PolicyState` DRAFT/ACTIVE/INACTIVE) ; `policy/repository/AuthorizationPolicyRepository` (`existsByCode`, `findByCode`, `search`) ; `policy/dtos/{request,response}/` (`PolicyCreateRequest`, `PolicyUpdateRequest`, `PolicyStateChangeRequest`, `PolicyResponse`) ; `policy/mapper/PolicyMapper` ; `policy/services/PolicyService` ; `policy/services/providers/PolicyServiceProvider` ; `policy/controllers/api/PolicyRestController` (`POST/GET /api/v1/policies`, `GET/PUT /{id}`, `POST /{id}/state`) ; `V6__create_policy_table.sql` ; tests `PolicyServiceProviderTest` (11), `PolicyIntegrationTest` (10).
- **Decisions S6 retenues (validees par le responsable le 2026-12-08, options recommandees)** :
  - **`DEC-POLICY-01` (modele de definition)** : **ACTE option 1** — definition **opaque** (texte/JSON conserve tel quel, non interprete) + metadonnees structurees (`code`, `name`, `description`, `state`, `priority`, `scope_type`/`scope_id`).
  - **`DEC-POLICY-02` (role vis-a-vis du moteur)** : **ACTE option 1** — **administration seule** ; `decision` n'evalue aucune politique et `policyVersion` reste `null` ; branchement reporte (S7 ou increment dedie).
  - **`DEC-POLICY-03` (portee + priorite)** : **ACTE option 1** — reutiliser `ScopeType` + `priority`, **sans arbitrage** de conflit au MVP ; coherence `scope_id` identique S4/S5.
  - **`DEC-POLICY-04` (versionnement)** : **ACTE option 1** — versionnement **leger** (`@Version` → 409, `created_at`/`updated_at`, audit `AuditTargetType.POLICY` avant/apres), etats `DRAFT`/`ACTIVE`/`INACTIVE`, aucune suppression physique (`R21`).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **Coherence de portee** : `normalizeScopeId` refuse un `scope_id` pour `PLATFORM` et l'exige pour `ORGANIZATION`/`PROJECT` (`InvalidRequestException` → 400, `R16`) ; meme `CHECK` cote base (`ck_authorization_policy_scope_id`), coherent avec `V5`.
  - **`changeState` et type d'audit** : `INACTIVE` journalise `DEACTIVATION`, tout autre etat journalise `UPDATE` (aucune transition interdite au MVP : `DRAFT`↔`ACTIVE`↔`INACTIVE` libres).
  - **`definition` jamais interpretee** : le provider se contente de la conserver et de la restituer ; aucune dependance vers `decision` (aucun moteur, `DEC-POLICY-02`, `R5`).
  - **DTO `priority` nullable** : entier cote requete (defaut `0` applique cote provider), `int` cote reponse.
- **En attente** : branchement du moteur d'evaluation (`DEC-POLICY-02`, `policyVersion` cote `decision`), arbitrage de priorite (`DEC-POLICY-03`), contrat Identity (`DEC-ALIGN-01` complet, `C2`, `C3`), validation en lot (`DEC-ARB-01/03/05/06`), `OPEN-SEC-10` (S7).

### S7 — Durcissement (2026-12-08)
- **Statut** : REALISE — `mvnw verify` vert (**132 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v6** inchange (aucune migration S7), `ddl-auto=validate` OK.
- **Livre (code)** : instrumentation **Micrometer** de `AuthorizationDecisionServiceProvider` (`Timer` `security.decision.latency`, `Counter` `security.decisions` tags `decision`/`reason`, `Counter` `security.decision.errors` tag `cause`) ; `OpenApiConfig` enrichi (`OpenApiCustomizer` ajoutant 400/401/403 partout, 404 si chemin `{id}`, 409 sur les creations a code unique, schema `ApiErrorResponse`) ; `@Schema` sur `AuthorizationDecisionRequest`/`AuthorizationDecisionResponse` ; exposition `metrics` du profil `prod`.
- **Livre (docs)** : `README.md` (racine), `docs/RUNBOOK.md` (exploitation, fail-closed, procedure de purge d'audit hors service), `docs/GUIDE_INTEGRATION.md` (flux Annexe A, contrats, client credentials ; provisoire tant que le contrat Identity est absent).
- **Livre (tests)** : `AuthorizationDecisionServiceProviderTest` (+2 tests metriques, `SimpleMeterRegistry`) ; `OpenApiContractTest` (3 tests : chemins, schemas, reponses d'erreur) ; `CrossScopeIsolationIntegrationTest` (4 tests : isolation croisee des portees).
- **Decisions S7 retenues (validees par le responsable le 2026-12-08, options recommandees)** :
  - **`DEC-S7-01` (metriques)** : **ACTE option 1** — instrumentation limitee au module `decision` (latence, issue `ALLOW`/`DENY` + `reason`, erreurs techniques).
  - **`DEC-S7-02` (retention d'audit)** : **ACTE option 1** — aucune purge automatique ; audit **append-only** (`R33`) preserve ; purge realisee **hors service** par l'exploitation (`docs/RUNBOOK.md` §5). `OPEN-SEC-08` **clos**.
  - **`DEC-S7-03` (tests de non-regression)** : **ACTE option 1** — isolation croisee des portees (DoD §23 « portees testees contre les acces croises »).
  - **`DEC-S7-04` (perimetre)** : **ACTE option 1** — S7 sans moteur d'evaluation des politiques ; `policyVersion` reste `null` ; branchement reporte (increment dedie).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **`OpenApiCustomizer` apres fusion springdoc** : un schema ajoute au bean `OpenAPI` est **ecrase** par la fusion springdoc (les schemas generes remplacent `components.schemas`). Le schema d'erreur doit donc etre (re)enregistre dans l'`OpenApiCustomizer` (execute **apres** la fusion) pour etre publie dans `/v3/api-docs`. Corrige apres un premier `verify` en echec sur `OpenApiContractTest.publishesDecisionAndErrorSchemas`.
  - **Metriques testables hors contexte Spring** : l'injection d'un `MeterRegistry` (`SimpleMeterRegistry`) dans le provider permet de verifier les compteurs/timers en test unitaire, sans Testcontainers.
- **En attente** : contrat Identity (`DEC-ALIGN-01` complet, `C2`, `C3`), validation en lot (`DEC-ARB-01/03/05/06`), `OPEN-SEC-10` (interface admin, non bloquant).

### KCB — Integration Keycloak, contrat JWT commun (2026-12-09)
- **Statut** : REALISE — `mvnw clean verify` vert (**180 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK). Perimetre : Security Service uniquement (PRD `PRD_ASPEN_Integration_Keycloak_Backend_v1_0.md`).
- **Livre** : `JwtConfig` durci (issuer **obligatoire**, audiences **obligatoires** non vides, `JwtTimestampValidator` avec `clock-skew`, validateur `aud` tolerant chaine/liste, validateur `iss` strict par egalite d'URL) ; `JwtProperties` etendu (`clockSkew`) ; `JwtClaimMapping` (mapping commun KCB-004) ; `AuthorizationDecisionRestController` delegue l'extraction des claims a `JwtClaimMapping` ; `application*.yaml` externalises ; tests `JwtDecoderTest` (13, JWKS WireMock), `JwtBearerIntegrationTest` (6, vrais Bearer via MockMvc), `JwtLoggingTest` (1, KCB-013), `JwtClaimMappingTest` (6) ; `support/TestTokens` (bi-cles RSA + signature RS256) ; dependance test `wiremock-standalone:3.13.2`.
- **Decisions KCB retenues (implementation du PRD, points ouverts `[A VALIDER]`)** :
  - **Fail-fast JWT** : `security.jwt.issuer-uri` et `security.jwt.audiences` non vides exigés au demarrage (KCB-003 « Must ») ; `jwk-set-uri` optionnel (decouverte OIDC via `issuer-uri` sinon). Toute configuration incomplete empeche le demarrage plutot que d'accepter des tokens non verifies.
  - **Audience** : `security-service` par defaut (`OPEN-SEC-07` ACTE : audience dediee) — PO-1 `[A VALIDER]` cote realm Keycloak.
  - **Clock skew** : defaut `PT30S`, surchargeable `SECURITY_JWT_CLOCK_SKEW` — PO-6 `[A VALIDER]`.
  - **Mapping claims** : `sub` = actorId, `azp`/`client_id` = service appelant, `account_status` = statut (noms parametres `security.decision.*`), `email`, `preferred_username`, `realm_access.roles` (roles techniques realm, jamais permissions metier) — PO-2 `[A VALIDER]`.
- **Constats techniques** :
  - `Jwt.getIssuer()` retourne une `URL` : la comparaison d'emetteur se fait sur `toString()` (bug corrige, teste par `acceptsValidToken`).
  - `aud` Keycloak peut etre chaine ou liste : le validateur accepte les deux formes.
  - Cache JWKS : le `JWKSource` JOSE sous-jacent a `NimbusJwtDecoder` met les cles en cache (verifie : 1 seule requete JWKS pour 3 decodages, `JwtDecoderTest.cachesJwksAcrossDecodes`) ; la rotation est couverte par la publication de cles multiples (`acceptsTokenSignedByRotatedKey`).
  - `wiremock-standalone` conserve le package `com.github.tomakehurst.wiremock` ; `stubFor` doit etre appele sur l'instance `WireMockServer` (le statique cible `localhost:8080`).
- **Hors perimetre (autres depots)** : KCB-005 a KCB-008 (client technique Identity), KCB-014 cote appelant (client Security de Project Management). KCB-009/010/014 deja couverts par les increments S4-S8 (claim `account_status`, `AccountStatusVerifier` fail-closed, aucune datasource Keycloak).
- **En attente** : validation des points ouverts PO-1/PO-2/PO-6 cote realm Keycloak et Identity ; contrat Identity (`DEC-ALIGN-01` complet) ; reception des evenements Keycloak (PO-7, reporte).
- **Transversal logging (ajout)** : logs consoles passes en **JSON structure** (format Logstash Spring Boot, `logging.structured.format.console`, surchargeable `LOGGING_STRUCTURED_FORMAT`) ; le `correlationId` du MDC est porte automatiquement par le formateur. Convention KCB-013 inchangee : aucun secret/token dans les logs (`JwtLoggingTest` re-valide sous format JSON).

### JWT — Autorisation des endpoints par claim `permissions` (2026-12-12)
- **Statut** : REALISE — `mvnw clean verify` vert (**185 tests**, 0 echec, 0 ignore, Spotless OK).
- **Contexte** : l'epurage a retire la conversion des roles realm (`realm_access.roles` → autorites Spring), interdite par le PRD Keycloak (KC-SEC-005 : les roles realm ne portent pas les permissions metier). Sans mecanisme de remplacement, tout Bearer etait refuse (403) sur les endpoints `@PreAuthorize('security.*')` — fail-closed, mais bloquant.
- **Decision (validee par le responsable)** : les autorites Spring proviennent d'un **claim JWT dedie `permissions`** (liste de codes, ex. `security.role.read`), emis par Keycloak via protocol mapper — le realm reste maitre de l'emission, le service ne convertit plus les roles realm.
- **Alimentation du claim (ACTE, validee par le responsable le 2026-12-12)** : le claim `permissions` est **enrichi par Identity** — Identity calcule les codes de permission du sujet (roles/affectations) et les publie vers Keycloak (attribut utilisateur ou endpoint, a specifier cote Identity/Keycloak) ; le protocol mapper Keycloak le reporte dans l'access token. Le service ne fait jamais confiance a une valeur fournie par l'appelant hors token signe.
- **Implementation** : `JwtPermissionsAuthoritiesConverter` (conserve `scope`/`scp` → `SCOPE_*` + ajoute les valeurs du claim en autorites telles quelles) ; `JwtProperties.permissionsClaim` parametre `security.jwt.permissions-claim` (defaut `permissions`, env `SECURITY_JWT_PERMISSIONS_CLAIM`) ; `JwtConfig.jwtAuthenticationConverter` cable sur le claim configure.
- **Cote realm (a provisionner)** : protocol mapper Keycloak ajoutant le claim `permissions` sur les access tokens clients appelant ce service, alimente par l'attribut publie par Identity ; codes du catalogue de permissions (PRD §10). **Canal acté** (`DEC-KCB-08`, identity-service, 2026-12-12) : Identity publie les codes comme attribut utilisateur Keycloak `permissions` via Admin API ; protocol mapper Keycloak → claim. **En attente** : implementation cote Identity (`KeycloakAdminService.updateUserAttributes` + republication) et creation du mapper realm.
- **Tests** : `JwtPermissionsAuthoritiesConverterTest` (4), `JwtBearerIntegrationTest.permissionsClaimGrantsAuthorities` (200 sur `/test/protected` avec `permissions: [test.read]`), `realmRolesDoNotGrantAuthorities` inchange (403).

### Republication du claim `permissions` vers Identity (2026-12-12)
- **Statut** : REALISE — `mvnw clean verify` vert (**196 tests**, 0 echec, 0 ignore, Spotless OK).
- **Contexte** : le claim JWT `permissions` est alimente par Identity (`DEC-KCB-08` acté, identity-service). Security est la source de verite des affectations et du catalogue : il doit donc calculer les codes effectifs et les pousser chez Identity.
- **Decision (validee par le responsable)** : Security **pousse** les codes a Identity — `POST /api/v1/internal/permissions` (`{subject, permissions[]}`) avec un token `client_credentials` (`azp`/`client_id` dans l'allowlist Identity). Identity ecrit l'attribut utilisateur Keycloak `permissions` ; le protocol mapper realm le reporte en claim.
- **Perimetre des codes publies** : permissions **effectives a la portee `PLATFORM`** (union des affectations `ACTIVE` + permissions des roles, `AssignmentService.effectiveRights(subjectId, PLATFORM, null)`) — coherent avec les `@PreAuthorize('security.*')` des endpoints d'administration.
- **Declencheurs** : evenements metier `SubjectPermissionsChangedEvent` / `RolePermissionsChangedEvent` publies par `AssignmentServiceProvider` (create/state) et `RoleServiceProvider` (permissions du role), consommes par `PermissionsSyncEventListener` en `@TransactionalEventListener(AFTER_COMMIT)` — **best-effort** : un echec de republication est compte (`security.identity.permissions.publish{outcome}`) et journalise, jamais propage (la mutation metier n'est pas rollbackee). Endpoint manuel `POST /api/v1/assignments/permissions/resync` (`PermissionsResyncResponse{subjects,published,failed}`) pour la resynchronisation globale.
- **Client** : `IdentityPermissionsClient` (token Keycloak `client_credentials` mis en cache, refresh unique sur 401, timeouts `aspen.integrations.identity.*`, HTTP/1.1 pour compatibilite WireMock) ; config `security.integration.identity` non requise cote Security (l'allowlist vit cote Identity).
- **Constats techniques** : `java.net.http` tente HTTP/2 par defaut — `JdkClientHttpRequestFactory` force `HttpVersion.HTTP_1_1` (WireMock/Jetty ne negocie pas h2c) ; Mockito strict stubs exige un stub par defaut `doNothing` avant un `doThrow` cible.
- **Alignement catalogue (resolu)** : les `@PreAuthorize` des controleurs utilisaient des autorites `security.assignment.*`, `security.audit.*`, `security.decision.*`, `security.policy.*`, `security.permission.*` absentes du catalogue V3. **Decision (validee par le responsable)** : enrichment du catalogue — migration `V7__seed_security_admin_permissions.sql` ajoute les 8 codes manquants (`security.assignment.read/manage`, `security.audit.read`, `security.decision.evaluate`, `security.permission.read/manage`, `security.policy.read/manage`), `owner_only` sur les actions de gestion coherentes avec `security.role.manage`/`security.permission.assign`. Les `@PreAuthorize` restent inchanges ; un role doit desormais porter ces codes pour que le claim `permissions` satisfasse les endpoints admin.
- **Cote realm (a provisionner)** : client `aspen-security-service` (audience `aspen-identity-api`), attribut utilisateur `permissions` + protocol mapper → claim `permissions` sur les access tokens.

### `context` — Contexte authentifie courant `GET /api/v1/security/me` (SEC-M03)
- **Statut** : REALISE (commit `0ff0cfa`) — `mvnw clean verify` vert ; aucune migration, aucune entite.
- **Exigence** : `SEC-M03` « Contexte authentifie courant (sub/issuer, droits transversaux utiles) obtenu depuis un token valide ; contrat reutilisable par frontend » ; regles `R2`, `R4`, `R6`, `R15`, `R18`, `R31`, `R33`.
- **Decision (retenue)** : le contrat de contexte se limite aux donnees **derivees du token de securite** — `subject` (claim `sub` via `JwtClaimMapping.subject`), `issuer` (claim `iss`) et autorites transversales (`Authentication.getAuthorities`, codes de permission et scopes). **Aucun token brut, aucun appel Identity, aucune persistance** : distinct du profil Identity (qui reste la source des donnees personnelles).
- **Implementation** : `context/controllers/api/AuthenticatedContextRestController` (`GET /api/v1/security/me`, controle accessible a tout porteur d'un token valide), `context/services/AuthenticatedContextService` (+`AuthenticatedContextServiceProvider`, normalise les autorites : non vides, distinctes, triees), `context/dtos/response/AuthenticatedContextResponse` (`record`).
- **Tests** : `AuthenticatedContextIntegrationTest` (3, Testcontainers + WireMock JWKS : contexte d'un token valide avec assertion `doesNotContain(token)`, `401` sans token, `401` signature invalide).

### Statut de compte Identity — `RestAccountStatusVerifier` (SEC-F-021 / OPEN-SEC-03)
- **Statut** : REALISE (commit `5633271`) — `mvnw clean verify` vert.
- **Exigence** : `SEC-F-021`/`AT-SEC-010` (attestation du compte avant action sensible) ; regles `R16`, `R17`, `R30`, `R32`, `R33`, `R43`. Realise le volet « controle Identity pour les actions sensibles » d'`OPEN-SEC-03`.
- **Decision (retenue)** : la verification reelle du statut est **activable** (`security.integrations.identity.account-status.enabled`, env `IDENTITY_ACCOUNT_STATUS_ENABLED`, defaut `false`) ; tant qu'elle est desactivee, `FailClosedAccountStatusVerifier` reste le repli **deny-by-default** (leve systematiquement `AccountStatusUnavailableException`, jamais un `ACTIVE` par defaut).
- **Implementation** : `integration/identity/RestAccountStatusVerifier` (`@ConditionalOnProperty`, token `client_credentials` mis en cache, renouvellement unique sur `401`, `GET /api/v1/internal/subjects/{subject}/status` — `200`+`ACTIVE` ⇒ actif ; `200` autre statut ou `404` (sujet sans identite ASPEN) ⇒ inactif ; reseau/`5xx`/contrat ⇒ `AccountStatusUnavailableException`), `FailClosedAccountStatusVerifier`, `AccountStatusUnavailableException`, `IdentityIntegrationProperties` (`security.integrations.identity.*`, timeouts bornes).
- **Tests** : `RestAccountStatusVerifierTest` (6, WireMock). Le client REST est isolable hors contexte Spring via un constructeur package-private `(RestClient, IdentityIntegrationProperties, Clock)`.

### Catalogues permissions V8/V9 — codes d'action PM et Identity (GAP-CONTRACT-01)
- **Statut** : REALISE (commit `4ad5aa4`) — migrations additives, sans changement de schema.
- **Decision (retenue)** : completer le catalogue `security_permission` avec les codes d'action emis par les services consommateurs mais absents des seeds `V3`/`V7`, faute de quoi toute operation protegee retourne `UNKNOWN_ACTION` → `DENY` (`GAP-CONTRACT-01`).
- **Implementation** : `V8__seed_project_management_permissions.sql` (35 codes d'action de project-management-service), `V9__seed_identity_permissions.sql` (11 codes d'action d'identity-service, complement de V8). Marquage `owner_only`/`criticality` provisoire, coherent avec `V3`, a affiner avec le referentiel des permissions.

### S9 — `session` : sessions Keycloak et deconnexion contextualisee (2026-12-18)
- **Statut** : REALISE — `mvnw clean verify` vert (**218 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v9** inchange (aucune migration S9), `ddl-auto=validate` OK.
- **Exigence** : `SEC-S01` (Should) « Consultation utilisateur des sessions Keycloak et deconnexion contextualisee si contrat natif deja integre » ; regles `SEC-R02/R03/R06/R08`, `R4`, `R6`, `R31`, `R32`, `R33`, `R43`, `R44`, `R46`.
- **Livre (integration)** : `integration/keycloak/` — `KeycloakAdminSessionClient` (SPI `listSessions(subject)` / `logout(subject)`), `KeycloakAdminSessionClientProvider` (`@Component`, token `client_credentials` mis en cache avec marge de 30 s, renouvellement unique sur `401`, `GET /admin/realms/{realm}/users/{id}/sessions`, `POST .../logout`, `RestClient` sur `HttpClient` HTTP/1.1 + `JdkClientHttpRequestFactory`, timeouts bornes), `KeycloakAdminProperties` (`security.keycloak.admin.*`, defauts realm `aspen`, `PT2S`/`PT5S`), `KeycloakSessionRecord`, `SessionUnavailableException`.
- **Livre (module `session`)** : `dtos/response/SessionResponse` (`id`, `ipAddress`, `start`, `lastAccess`, `@Schema`), `services/SessionService` (interface), `services/providers/SessionServiceProvider` (delegation + mapping DTO), `controllers/api/SessionRestController` (`GET`/`DELETE /api/v1/security/sessions`).
- **Livre (transverse)** : `GlobalExceptionHandler` — `SessionUnavailableException` → `503 SERVICE_UNAVAILABLE` ; `OpenApiConfig` — reponse `503` documentee sur les chemins `/api/v1/security/sessions` ; `application.yaml` — bloc `security.keycloak.admin.*` (`KEYCLOAK_ADMIN_*`).
- **Livre (tests)** : `KeycloakAdminSessionClientProviderTest` (4, WireMock : jeton admin, `POST .../logout`, configuration incomplete → fail-closed, `5xx` Keycloak) ; `SessionServiceProviderTest` (4, Mockito) ; `SessionIntegrationTest` (4, Testcontainers + 2 `WireMockServer` JWKS/Keycloak : liste, logout, `503`, `401` sans token).
- **Decisions S9 retenues (validees par le responsable le 2026-12-18, options recommandees)** :
  - **`DEC-S9-01` (consultation)** : **ACTE option 1** — proxy lecture Keycloak Admin REST a la demande, aucune table/entite/cache (PRD §4), sujet cible = `sub` du token courant.
  - **`DEC-S9-02` (deconnexion)** : **ACTE option 1** — logout Keycloak du sujet courant uniquement, `204` sans promesse de revocation immediate (`SEC-R06`).
  - **`DEC-S9-03` (indisponibilite)** : **ACTE option 1** — `503` fail-closed via `SessionUnavailableException`, aucun repli (`SEC-R03`/`R17`).
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **HTTP/1.1 force** : comme `IdentityPermissionsClientProvider`, `java.net.http` negocie h2c par defaut ; `HttpVersion.HTTP_1_1` est impose pour rester compatible WireMock/Jetty.
  - **Test du client isolable hors contexte Spring** : le provider expose un constructeur package-private `(RestClient, KeycloakAdminProperties, Clock)` permettant d'injecter un `RestClient` construit sur un `WireMockServer`, sans demarrer l'application (un test sur le constructeur `@Autowired` provoquait un `HttpTimeoutException`).
  - **Contrat Keycloak Admin** : le realm doit exposer un client technique habilite `manage-users` (voir `security.keycloak.admin.*`) ; sans `token-uri`/`client-id`/`client-secret`, le service **refuse** (`503`) plutot que de tenter un appel non authentifie.
- **En attente** : provisionnement du client technique Keycloak Admin cote realm (audience/habilitation `manage-users`) ; contrat Identity (`DEC-ALIGN-01` complet, `C2`, `C3`) ; validation en lot (`DEC-ARB-01/03/05/06`) ; `OPEN-SEC-10` (interface admin, non bloquant).

### S10 — `indicator` : indicateurs agreges de securite (2026-12-18)
- **Statut** : REALISE — `mvnw clean verify` vert (**223 tests**, 0 echec, 0 ignore, Spotless OK, JaCoCo OK) ; Flyway **v9** inchange (aucune migration S10), `ddl-auto=validate` OK.
- **Exigence** : `SEC-C01` (Could) « Dashboard/indicateurs de securite » ; sert `SEC-NF-006` (observabilite : indicateurs de refus/erreurs) ; regles `R1`, `R4`, `R5`, `R6`, `R9`, `R31`, `R33`, `R44`, `R45`.
- **Livre (module `indicator`)** : `dtos/response/SecurityIndicatorsResponse` (`record` : `StateCounts`/`PolicyStateCounts`/`DecisionCounts`), `services/SecurityIndicatorService` (interface), `services/providers/SecurityIndicatorServiceProvider` (agregation via les interfaces `Service` de `permission`/`role`/`assignment`/`policy`/`audit`, `R5`), `controllers/api/SecurityIndicatorRestController` (`GET /api/v1/security/indicators`, `@PreAuthorize("hasAuthority('security.audit.read')")`).
- **Livre (transverse)** : `audit` — `AuthorizationDecisionAuditRepository.countByDecision` + `AuditService.countDecisions(Decision)` (+Provider, `@Transactional(readOnly = true)`) pour la repartition `ALLOW`/`DENY`. `OpenApiConfig` documente automatiquement 400/401/403 sur le nouveau chemin (reponses standard appliquees a chaque operation, `R11`).
- **Livre (tests)** : `SecurityIndicatorServiceProviderTest` (2, Mockito : agregation des comptages par les interfaces `Service`, zeros sans donnees), `SecurityIndicatorIntegrationTest` (3, Testcontainers : lecture pour `security.audit.read` avec comptage reel, `401` sans token, `403` sans autorite).
- **Decision S10 retenue (validee par le responsable le 2026-12-18, option recommandee)** :
  - **`DEC-S10-01` (agregation)** : **ACTE option 1** — instantane en lecture seule agrege via les interfaces `Service` des modules, **sans persistance propre** (aucune entite, migration ni repository), acces reserve a `security.audit.read`.
- **Constats techniques a l'implementation** (outillage, non fonctionnels, reversibles) :
  - **Comptage borne** : les volumes sont obtenus par la pagination existante avec une page de taille 1 (`totalElements()`), ce qui evite d'introduire des methodes `count` dans le contrat des modules (`R5`) tout en ne chargeant aucune ligne.
  - **Sans migration** : `indicator/` ne porte ni `entities/` ni `repository/`, conforme `R1`/`R2` ; aucun changement de schema (Flyway reste en v9).
- **En attente** : `SEC-C01` (Could) reste un indicateur de demonstration locale — perimetre limité a la posture interne (gouvernance + decisions), sans dashboard graphique ni export ; contrat Identity (`DEC-ALIGN-01` complet, `C2`, `C3`) ; `OPEN-SEC-10` (interface admin, non bloquant).
