ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

## **ASPEN** 

# **PRODUCT REQUIREMENTS DOCUMENT** 

### **Microservice Security Service** 

**Version 1.0 — Référentiel fonctionnel et technique** Statut : base de référence à valider avant implémentation Date : 7 décembre 2026 

ASPEN — Security Service | Version 1.0 | 1 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

#### **Historique et contrôle du document** 

|**Champ**|**Valeur**|
|---|---|
|Produit|ASPEN — plateforme web de gestion et simulation de<br>projets|
|Composant|aspen-security-service|
|Document|PRD — SecurityService|
|Version|1.0|
|Périmètre|Autorisation centralisée, rôles, permissions, politiques,<br>décisions et audit de sécurité|
|Technologie cible|Java JDK 25, Spring Boot, Maven, PostgreSQL,<br>REST/JSON|
|Statut|Base de référence à valider|



##### **Historique des versions** 

|**Version**|**Date**|**Description**|
|---|---|---|
|||Création du PRD du microservice|
|1.0|07/12/2026|Security Service à partir des|
|||décisions d’architecture ASPEN.|



#### **1. Résumé exécutif** 

Security Service est le microservice central d’autorisation d’ASPEN. Il fournit aux autres composants une capacité commune d’évaluation des droits : déterminer si un utilisateur, dans un contexte donné, peut réaliser une action sur une ressource. Il gère les rôles, permissions, politiques d’accès, affectations et décisions ALLOW/DENY, ainsi que leur traçabilité. 

Security Service ne remplace pas Keycloak. Keycloak authentifie l’utilisateur et émet les JWT. Chaque microservice valide localement le JWT. Security Service exploite l’identité authentifiée et son contexte pour prendre les décisions d’autorisation métier. Les microservices consommateurs restent responsables de la protection locale de leurs endpoints et de l’application effective de la décision. 

#### **2. Contexte et architecture ASPEN** 

ASPEN est organisé autour de trois microservices backend indépendants : Identity Service, Security Service et Project Management Service. Chaque microservice possède sa base de données. Les échanges interservices du MVP utilisent REST/JSON. 

|**Composant**|**Responsabilité**|
|---|---|
|Keycloak|Authentification, sessions, mots de passe, fédération<br>Google,émission des JWT.|
|Identity Service|Identité et profil ASPEN, statut du compte, cycle de vie,<br>demandes d’accès et intégration administrative Keycloak.|
|Security Service|Rôles, permissions, politiques, affectations, décisions<br>d’autorisation et audit de sécurité.|
|Project Management Service|Organisations, projets, planning, ressources, finances,<br>exécution et reporting.|
|Frontend React/Aurora|Interface utilisateur ; affichage adapté aux permissions ;<br>ne constituejamais une frontière de sécurité.|



ASPEN — Security Service | Version 1.0 | 2 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

Bases de données indépendantes : identity_db, security_db, project_db et base Keycloak. Aucun accès direct à une base d’un autre service, aucune jointure inter-base et aucune clé étrangère entre bases de microservices. 

#### **3. Objectifs** 

- Centraliser les décisions d’autorisation métier d’ASPEN dans un service dédié. 

- Administrer les rôles, permissions, politiques et affectations de manière cohérente. 

- Permettre à Identity Service et Project Management Service de demander une décision d’accès via REST/JSON. 

- Appliquer une séparation claire entre authentification, identité et autorisation. 

- Tracer les changements de configuration de sécurité et les décisions sensibles. 

- Appliquer le principe du moindre privilège et le refus par défaut. 

- Fournir des contrats d’API stables, testables et documentés. 

- Permettre une évolution progressive vers des politiques plus fines sans imposer un moteur complexe au MVP. 

#### **4. Hors périmètre** 

- Authentifier les utilisateurs, stocker leurs mots de passe ou gérer les sessions de connexion : responsabilité de Keycloak. 

- Être le référentiel maître des profils et statuts de comptes : responsabilité d’Identity Service. 

- Remplacer la validation JWT locale effectuée par chaque microservice. 

- Contenir les règles métier détaillées de gestion des projets ou de simulation. 

- Accéder directement aux bases identity_db ou project_db. 

- Fournir une interface frontend complète d’administration dans le périmètre de ce seul microservice ; les API doivent toutefois permettre sa réalisation. 

- Remplacer les contrôles d’accès locaux et les validations de propriété/contexte dans les services métier. 

#### **5. Principes et décisions d’architecture** 

|**ID**|**Décision**|**Conséquence**|
|---|---|---|
|SEC-DEC-001|Microservice autonome|Dépôt privé aspen-security-service,<br>application Spring Boot<br>indépendante.|
|SEC-DEC-002|Architecture modulaire en couches|Organisation modulaire et couches<br>controller, service, repository,<br>domain/model, DTO et configuration ;<br>pas d’architecture hexagonale<br>imposée.|
|SEC-DEC-003|Base dédiée|PostgreSQL security_db, migrations<br>Flyway ;aucune tablepartagée.|
|SEC-DEC-004|REST/JSON pour le MVP|Communication synchrone avec les<br>consommateurs ; pas de<br>Kafka/RabbitMQau MVP.|
|SEC-DEC-005|Keycloak séparé|Keycloak authentifie ; Security<br>Service autorise.|
|SEC-DEC-006|JWT validé localement|Le consommateur valide le JWT<br>avant de demander une décision<br>d’autorisation.|
|||Les règles et affectations|
|SEC-DEC-007|Décision centralisée|d’autorisation ASPEN sont<br>administrées dans SecurityService.|
|||En cas d’indisponibilité ou de réponse|
|SEC-DEC-008|Fail closed|non fiable, l’opération protégée est<br>refusée.|



ASPEN — Security Service | Version 1.0 | 3 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|||Livrer une base robuste de rôles,|
|---|---|---|
|SEC-DEC-009|MVP équilibré|permissions et décisions, puis|
|||enrichir lespolitiques avancées.|



#### **6. Acteurs et responsabilités** 

|**Acteur**|**Responsabilités**|
|---|---|
|Owner d’organisation|Conserve les responsabilités de gouvernance réservées<br>au propriétaire selon les règles ASPEN ; peut déléguer<br>des permissions sans perdre ses prérogatives<br>automatiques.|
|Administrateur autorisé|Administre uniquement les rôles et permissions<br>explicitement délégués ; ne reçoit pas automatiquement<br>tous les droits degouvernance.|
|Responsable de projet / Project Manager|Exerce les actions de gestion de projet accordées par les<br>affectations etpolitiques applicables.|
|Membre d’organisation/projet|Dispose des droits correspondant à son appartenance et<br>à sonpérimètre.|
|Identity Service|Demande ou consulte les décisions nécessaires à ses<br>opérations protégées ; fournit l’identifiant d’acteur<br>authentifié.|
|Project Management Service|Demande des décisions pour les actions métier et<br>applique le résultat.|
|Administrateur technique|Configure l’environnement, les clients interservices et les<br>paramètres d’exploitation, sans être automatiquement<br>administrateur métier.|



#### **7. Modèle d’autorisation** 

#### **7.1 Principes** 

- Refus par défaut : toute action non explicitement autorisée est refusée. 

- Moindre privilège : un utilisateur ne reçoit que les droits nécessaires à ses responsabilités. 

- Séparation des responsabilités : l’authentification est distincte de l’autorisation. 

- Portée : les droits peuvent être globaux, organisationnels ou limités à un projet selon la ressource et la politique. 

- Contexte : la décision peut tenir compte de l’acteur, de l’action, de la ressource, de son organisation, du projet et de l’état pertinent fourni par le service métier. 

- Non-contournement : une réponse ALLOW n’autorise que l’action et la ressource décrites dans la demande. 

#### **7.2 Concepts fonctionnels** 

|**Concept**|**Définition**|
|---|---|
|Utilisateur/acteur|Identité ASPEN représentée par un identifiant stable issu<br>du contexte d’authentification ; Security Service ne gère<br>pas leprofil utilisateur.|
|Rôle|Regroupement nommé de permissions correspondant à<br>une fonction ou responsabilité.|
|Permission|Droit atomique exprimant une action sur un type de<br>ressource ou une capacité.|



ASPEN — Security Service | Version 1.0 | 4 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|Affectation|Association d’un rôle ou d’une permission à un acteur<br>dans uneportée donnée.|
|---|---|
|Portée (scope)|Périmètre d’application : plateforme, organisation ou<br>projet,selon la ressource.|
|Politique|Règle combinant sujet, action, ressource et contexte pour<br>décider d’un accès.|
|Décision|Résultat ALLOW ou DENY, accompagné d’un code/motif<br>exploitable et d’un identifiant de corrélation.|
|Contexte de ressource|Informations minimales nécessaires à la décision, fournies<br>par le microservicepropriétaire de la ressource.|



#### **7.3 Modèle recommandé pour le MVP** 

Le MVP utilise un modèle RBAC (Role-Based Access Control) enrichi par des portées organisation/projet et des contrôles contextuels ciblés. Les règles plus avancées de type ABAC peuvent être ajoutées progressivement, sans rendre le modèle initial inutilement complexe. 

Security Service ne doit pas inventer ni maintenir une copie complète des organisations, projets ou appartenances. Project Management Service demeure propriétaire des organisations, projets et memberships. Pour une décision nécessitant ces informations, le service métier fournit un contexte fiable ou Security Service appelle un contrat dédié convenu ; aucune lecture directe de project_db n’est autorisée. 

#### **8. Exigences fonctionnelles** 

|**ID**|**Fonctionnalité**|**Exigence**|**Priorité**|
|---|---|---|---|
|SEC-F-001|Gestion des rôles|Créer, consulter, modifier<br>et désactiver les rôles<br>ASPEN selon les<br>permissions<br>d’administration.|Must|
|SEC-F-002|Gestion des permissions|Définir un catalogue de<br>permissions atomiques et<br>leur description<br>fonctionnelle.|Must|
|SEC-F-003|Association rôle-<br>permission|Associer et retirer des<br>permissions à un rôle avec<br>contrôle des privilèges de<br>l’acteur.|Must|
|SEC-F-004|Affectation des rôles|Affecter ou retirer un rôle à<br>un acteur dans une portée<br>autorisée.|Must|
|SEC-F-005|Portées|Prendre en charge les<br>portées plateforme,<br>organisation et projet<br>lorsquepertinentes.|Must|
|SEC-F-006|Décision d’autorisation|Fournir une API de décision<br>ALLOW/DENY à partir de<br>l’acteur, l’action, la<br>ressource et le contexte.|Must|
|SEC-F-007|Refus par défaut|Refuser toute demande<br>invalide, incomplète,<br>inconnue ou non<br>explicitement autorisée.|Must|



ASPEN — Security Service | Version 1.0 | 5 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|||Évaluer les rôles,<br>||
|---|---|---|---|
|SEC-F-008|Décision multi-critères|permissions, portée et<br>conditions contextuelles<br>prévuespar lapolitique.|Must|
|SEC-F-009<br>SEC-F-010|Délégation contrôlée<br>Protection Owner|Permettre à un Owner de<br>déléguer des permissions<br>précises à des Admins<br>sans transférer<br>automatiquement les<br>prérogatives Owner-only.<br>Préserver les droits<br>automatiques et<br>responsabilités de<br>gouvernance du<br>propriétaire d’organisation<br>conformément aux règles<br>ASPEN.|Must<br>Must|
|SEC-F-011|Séparation des<br>organisations|Empêcher l’utilisation d’une<br>permission d’une<br>organisation pour agir dans<br>une autre organisation<br>sans droit explicite.|Must|
|SEC-F-012|Séparation des projets|Respecter la portée projet<br>et les appartenances<br>vérifiées par le service<br>propriétaire desprojets.|Must|
|SEC-F-013|Consultation des droits|Permettre de consulter les<br>rôles et permissions<br>effectifs d’un acteur dans<br>uneportée autorisée.|Must|
|SEC-F-014|Historique des<br>changements|Tracer les créations,<br>modifications, affectations<br>et révocations de droits.|Must|
|SEC-F-015|Audit des décisions|Tracer les décisions<br>sensibles avec acteur,<br>action, ressource, résultat<br>et corrélation, sans exposer<br>de secrets.|Must|
|SEC-F-016|Contrôle des privilèges|Empêcher un<br>administrateur de<br>s’accorder des droits<br>supérieurs à ceux qu’il peut<br>déléguer.|Must|
|SEC-F-017|Décisions explicables|Retourner un code de<br>décision et un motif<br>fonctionnel non sensible ;<br>ne pas exposer les règles<br>internes confidentielles.|Should|
|SEC-F-018|Idempotence|Les opérations<br>d’affectation/révocation<br>doivent éviter les doublons<br>et produire un résultat<br>déterministe.|Must|
|SEC-F-019|Versionnement|Conserver les dates et<br>auteurs des modifications<br>de rôles, permissions et<br>politiques.|Should|



ASPEN — Security Service | Version 1.0 | 6 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|||Permettre||
|---|---|---|---|
|SEC-F-020|Administration des<br>politiques|d’activer/désactiver et de<br>versionner des politiques<br>selon un périmètre<br>autorisé.|Should|
|SEC-F-021|Vérification du compte|Tenir compte de l’état<br>actif/non actif transmis ou<br>confirmé par le mécanisme<br>prévu ; ne pas devenir<br>propriétaire du cycle de vie<br>du compte.|Must|
|SEC-F-022|Client interservice|Authentifier les appels<br>techniques des<br>microservices<br>consommateurs et<br>distinguer l’identité du<br>service de l’acteur<br>utilisateur.|Must|
|SEC-F-023|Santé et disponibilité|Exposer des endpoints de<br>santé et de readiness pour<br>l’exploitation.|Must|
|SEC-F-024|Documentation API|Publier un contrat OpenAPI<br>des endpoints et schémas<br>de décision.|Must|



#### **9. Contrat de décision d’autorisation** 

#### **9.1 Requête logique** 

Chaque demande de décision doit contenir au minimum les éléments suivants. Les noms exacts des champs JSON seront fixés dans le contrat OpenAPI. 

|**Champ logique**|**Description**|
|---|---|
|requestId/correlationId|Identifiant unique ou de corrélationpour le suivi.|
|actorId|Identifiant stable de l’utilisateur ASPEN issu du contexte<br>validé.|
|action|Action demandée,issue du catalogue depermissions.|
|resourceType|Type de ressource concernée.|
|resourceId|Identifiant de la ressource lorsque applicable.|
|scopeType/scopeId|Portée organisation/projet/plateforme lorsquepertinente.|
|context|Attributs contextuels minimaux et fiables nécessaires à la<br>décision.|
|clientService|Microservice appelant, authentifié comme client<br>technique.|



#### **9.2 Réponse logique** 

|**Champ logique**|**Description**|
|---|---|
|decision|ALLOW ou DENY.|
|decisionId|Identifiant de décisionpour audit et corrélation.|
|reasonCode|Code fonctionnel stable, sans divulguer d’informations<br>sensibles.|



ASPEN — Security Service | Version 1.0 | 7 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|policyVersion|Version depolitique évaluée si applicable.|
|---|---|
|evaluatedAt|Horodatage de la décision.|
|correlationId|Identifiant de corrélationpropagé.|



Un refus d’accès métier est un résultat de décision explicite (DENY). Une erreur technique, une demande mal formée ou une dépendance indisponible ne doit jamais être interprétée comme ALLOW. 

#### **9.3 Exemple illustratif de contrat** 

Exemple conceptuel uniquement ; les routes et noms exacts restent à figer dans OpenAPI : 

```
POST /api/v1/authorization/decisions
{
  "actorId": "user-123",
  "action": "project.delete",
  "resourceType": "project",
  "resourceId": "project-456",
  "scope": { "type": "organization", "id": "org-789" },
  "context": { "clientService": "project-management-service" }
}
Réponse :
{
  "decision": "DENY",
  "reasonCode": "MISSING_PERMISSION",
  "decisionId": "decision-abc",
  "correlationId": "corr-xyz"
}
```

#### **10. Catalogue initial de permissions** 

Le catalogue ci-dessous constitue une base fonctionnelle initiale. Il devra être affiné avec le PRD Project Management Service et le modèle d’organisation/projet. Les noms sont des identifiants techniques proposés, non des endpoints. 

|**Domaine**|**Exemples depermissions**|
|---|---|
|Organisation|organization.read, organization.update,<br>organization.delete, organization.members.manage,<br>organization.admin.delegate|
|Projet|project.create, project.read, project.update, project.delete,<br>project.archive, project.members.manage|
|Planning|activity.create, activity.read, activity.update,<br>activity.delete,dependency.manage,calendar.manage|
|Ressources|resource.create, resource.read, resource.update,<br>resource.assign,resource.unassign|
|Finances|budget.read,budget.manage,cost.read,cost.manage|
|Exécution|execution.read, execution.update, progress.update,<br>issue.manage|
|Reporting|report.read,report.create,report.export,report.share|
|Identité et administration|identity.read, account.manage, security.role.read,<br>security.role.manage,security.permission.assign|



Les permissions exactes doivent respecter les règles de gouvernance Owner-only et les délégations granulaires. Les opérations sensibles doivent pouvoir exiger une permission dédiée plutôt qu’un rôle global. 

ASPEN — Security Service | Version 1.0 | 8 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

#### **11. Règles de gouvernance et délégation** 

- L’Owner d’une organisation conserve les droits de gouvernance qui lui sont réservés, même lorsqu’il délègue la gestion courante à un Project Manager ou à un Admin. 

- Un Admin reçoit uniquement les permissions explicitement accordées par l’Owner ; le rôle Admin n’implique pas automatiquement tous les droits. 

- Un administrateur ne peut pas attribuer une permission qu’il ne possède pas ou qu’il n’est pas habilité à déléguer. 

- Les permissions Owner-only ne peuvent pas être transférées par une délégation ordinaire. 

- Les affectations doivent être limitées à l’organisation ou au projet concerné. 

- Les révocations prennent effet selon la politique de cohérence et de cache définie ; les actions sensibles ne doivent pas dépendre d’un cache périmé non maîtrisé. 

#### **12. Sécurité et authentification interservices** 

- Les appels entrants des consommateurs doivent être authentifiés et autorisés ; l’identité technique du service appelant doit être distincte de l’acteur utilisateur. 

- Les microservices valident localement les JWT Keycloak avant tout appel à Security Service. 

- Les appels interservices utilisent un mécanisme technique sécurisé, recommandé : OAuth 2.0 Client Credentials avec clients dédiés et scopes minimaux. 

- Security Service ne doit pas accepter un actorId libre comme preuve d’identité. Il doit s’assurer que l’acteur est cohérent avec le contexte utilisateur transmis et le service appelant. 

- Les permissions et décisions ne doivent jamais être modifiables par un simple utilisateur non habilité. 

- Les secrets techniques ne sont jamais stockés dans le code ou les journaux. 

- Les endpoints administratifs et de décision doivent être protégés contre l’accès direct non autorisé. 

- Le refus est la règle en cas de token invalide, appel technique non authentifié, contexte incohérent ou erreur de politique. 

#### **13. Exigences non fonctionnelles** 

|**ID**|**Domaine**|**Exigence**|
|---|---|---|
|SEC-NF-001|Disponibilité|Fournir des contrôles de santé et une<br>procédure de redémarrage ; les<br>consommateurs doivent gérer les<br>erreurs.|
|SEC-NF-002|Performance|Les décisions courantes doivent être<br>rapides ; mesurer la latence et<br>optimiser les lectures sans sacrifier la<br>cohérence.|
|SEC-NF-003|Résilience|Aucune panne ou timeout ne doit se<br>transformer en autorisation implicite.|
|SEC-NF-004|Scalabilité|Le service doit pouvoir être répliqué<br>horizontalement sans état local<br>indispensable.|
|SEC-NF-005|Maintenabilité|Code modulaire, conventions<br>communes, documentation OpenAPI<br>et migrations Flyway.|
|SEC-NF-006|Observabilité|Logs structurés, métriques,<br>traces/correlationId et indicateurs de<br>refus/erreurs.|
|SEC-NF-007|Sécurité|Protection des endpoints, validation<br>des entrées, moindre privilège et<br>secrets externalisés.|
|SEC-NF-008|Auditabilité|Historique fiable des changements<br>de droits et des décisions sensibles.|



ASPEN — Security Service | Version 1.0 | 9 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

|SEC-NF-009|Compatibilité|Java JDK 25, Spring Boot et<br>dépendances compatibles, versions<br>épinglées.|
|---|---|---|
|||Contraintes de cohérence en base,|
|SEC-NF-010|Intégrité|transactions et opérations<br>idempotentes.|



#### **14. Données et persistance** 

Security Service est propriétaire de ses données d’autorisation. Le schéma logique devra être détaillé dans la conception technique et implémenté par migrations Flyway. Les noms ci-dessous sont indicatifs. 

|**Entité logique**|**Responsabilité/ donnéesprincipales**|
|---|---|
|security_role|Identifiant, code unique, nom, description, état, portée<br>éventuelle,dates.|
|security_permission|Code unique, domaine, action, ressource, description,<br>criticité.|
|role_permission|Association entre rôles etpermissions.|
|subject_role_assignment|Affectation d’un rôle à un acteur, portée, dates d’effet,<br>auteur,état.|
|subject_permission_assignment|Permission directe si autorisée par les règles de<br>gouvernance.|
|authorization_policy|Définition,état,version, priorité etportée de lapolitique.|
|authorization_decision_audit|Acteur, service appelant, action, ressource, résultat,<br>reasonCode,horodatage,corrélation.|
|security_change_audit|Historique des changements de rôles, permissions,<br>politiques et affectations.|



Aucune FK vers les bases Identity ou Project Management. Les identifiants externes sont conservés comme références logiques. La suppression physique des rôles/permissions déjà référencés doit être évitée ; privilégier désactivation/archivage. 

#### **15. API et conventions** 

- API REST versionnée sous /api/v1. 

- JSON pour les requêtes et réponses. 

- DTO dédiés ; ne pas exposer directement les entités JPA. 

- Validation des entrées avec Jakarta Bean Validation. 

- Erreurs normalisées et codes fonctionnels stables. 

- Pagination pour les endpoints de consultation de collections. 

- OpenAPI pour la documentation des contrats. 

- Correlation ID propagé entre services. 

- Idempotence des opérations de création/affectation/révocation lorsque nécessaire. 

Les routes exactes seront confirmées lors de la conception détaillée. Familles d’API attendues : /roles, /permissions, /assignments, /authorization/decisions, /policies, /audit et /actuator. 

#### **16. Gestion des erreurs** 

|**Situation**|**Comportement attendu**|
|---|---|
|JWT invalide ou expiré|401;aucune décision ALLOW.|



ASPEN — Security Service | Version 1.0 | 10 

||ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT|
|---|---|
|Client interservice non authentifié|401/403 selon le cas ; journaliser l’événement sans<br>secret.|
|Permission absente|Décision DENY avec reasonCode stable.|
|Portée incohérente|DENY ; ne pas déduire une portée à partir d’une donnée<br>non fiable.|
|Ressource inconnue|DENY ou erreur métier contrôlée selon le contrat ; jamais<br>ALLOW.|
|Security Service indisponible|Le consommateur refuse l’opération protégée (fail<br>closed).|
|Contexte incomplet|Rejet contrôlé;nepas compléterpar des hypothèses.|
|Conflit de modification|409 ou réponse métier normalisée ; aucune mise à jour<br>partielle non maîtrisée.|



#### **17. Audit et traçabilité** 

- Tracer toute modification de rôle, permission, politique ou affectation : avant/après, auteur, horodatage et portée. 

- Tracer les décisions sensibles avec l’acteur, le client appelant, l’action, la ressource, le résultat et la corrélation. 

- Éviter de journaliser des données personnelles non nécessaires ou des payloads complets. 

- Protéger l’accès aux historiques d’audit ; leur consultation est elle-même contrôlée. 

- Définir les durées de conservation et les règles d’archivage avant production. 

- Les événements doivent être cohérents avec les audits d’Identity Service et Project Management Service sans partager leurs bases. 

#### **18. Tests et critères d’acceptation** 

|**ID**|**Scénario**|**Critère d’acceptation**|
|---|---|---|
|AT-SEC-001|JWT|Un JWT valide et destiné à Security<br>Service est accepté ; token<br>invalide/expiré/mauvaise audience<br>rejeté.|
|AT-SEC-002|Décision ALLOW|Un acteur disposant de la permission<br>dans la bonneportée reçoit ALLOW.|
|AT-SEC-003|Décision DENY|Un acteur sans permission reçoit<br>DENY.|
|AT-SEC-004|Refus par défaut|Une action inconnue ou une<br>demande incomplète ne produit<br>jamais ALLOW.|
|AT-SEC-005|Isolation portée|Un droit accordé dans une<br>organisation ne permet pas d’agir<br>dans une autre.|
|AT-SEC-006|Owner|Les droits réservés à l’Owner sont<br>conservés malgré la délégation.|
|AT-SEC-007|Délégation|Un Admin ne peut déléguer que les<br>permissions explicitement autorisées.|
|AT-SEC-008|Privilèges|Un administrateur ne peut pas<br>s’octroyer desprivilèges supérieurs.|
|AT-SEC-009|Client technique|Un service consommateur authentifié<br>peut demander une décision selon<br>son périmètre ; un client inconnu est<br>rejeté.|
|AT-SEC-010|Fail closed|Une panne/timeout Security Service<br>entraîne le refus de l’opération<br>protégée côté consommateur.|



ASPEN — Security Service | Version 1.0 | 11 

||ASPEN||  PRODUCT REQUIREMENTS DOCUMENT|
|---|---|---|
|AT-SEC-011|Audit changements|Toute modification de<br>rôle/permission/affectation est<br>tracée.|
|AT-SEC-012|Audit décisions|Les décisions sensibles sont<br>traçables avec correlationId.|
|AT-SEC-013|Idempotence|La répétition d’une affectation ne<br>créepas de doublon.|
|AT-SEC-014|Base isolée|Aucune lecture/écriture directe dans<br>identity_db ouproject_db.|
|AT-SEC-015|OpenAPI|Les contrats API sont documentés et<br>testables.|
|AT-SEC-016|Tests intégration|Les tests avec<br>PostgreSQL/Testcontainers vérifient<br>persistance, transactions et règles<br>d’autorisation.|



#### **19. Livrables attendus** 

- Application Spring Boot du dépôt aspen-security-service. 

- Architecture modulaire en couches et configuration par environnement. 

- Schéma PostgreSQL security_db et migrations Flyway. 

- Catalogue initial des rôles et permissions validé. 

- API de gestion des rôles, permissions, affectations et politiques. 

- API de décision d’autorisation REST/JSON. 

- Configuration de validation JWT Keycloak et authentification des clients interservices. 

- Audit des modifications et décisions. 

- Documentation OpenAPI et guide d’intégration pour Identity et Project Management. 

- Tests unitaires, tests d’intégration PostgreSQL/Testcontainers et tests de sécurité. 

- Configuration Actuator, logs structurés, correlationId et métriques. 

- README d’installation, configuration, exécution et tests. 

#### **20. Dépendances et prérequis** 

|**Dépendance**|**Description**|
|---|---|
|Keycloak|Issuer, realm aspen, audiences/claims et stratégie de<br>validation JWT.|
|Identity Service|Identifiant utilisateur stable, statut du compte et contrats<br>de demande d’autorisation.|
|Project Management Service|Propriétaire des organisations, projets et memberships ;<br>doit fournir un contexte de ressource fiable.|
|PostgreSQL|Base dédiée security_db.|
|SpringSecurity|Resource Server JWT et sécurité des endpoints.|
|Client Credentials|Clients techniques distincts pour chaque microservice<br>consommateur.|
|Conception métier|Catalogue de permissions, règles Owner-only et matrice<br>des rôles à valider.|



#### **21. Points ouverts à arbitrer** 

###### **<u><mark>Question</mark></u>** 

**<mark>ID</mark>** 

ASPEN — Security Service | Version 1.0 | 12 

||ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT|
|---|---|
|OPEN-SEC-01|Matrice complète des rôles et permissions par domaine<br>fonctionnel.|
|OPEN-SEC-02|Liste des permissions strictement réservées à Owner et<br>règles de délégation.|
|OPEN-SEC-03|Source et méthode de vérification du statut actif ASPEN<br>lors d’une décision : claim fiable, contrôle Identity ou<br>stratégie combinée.|
|OPEN-SEC-04|Contrat de contexte entre Project Management Service<br>et Security Service : données transmises et données que<br>le service doit vérifier.|
|OPEN-SEC-05|Modèle exact des portées et priorité entre rôle global,<br>organisation etprojet.|
|OPEN-SEC-06|Politique de cache des décisions, invalidation et<br>cohérence après révocation.|
|OPEN-SEC-07|Authentification interservices : clients Keycloak, scopes<br>et audiences exacts.|
|OPEN-SEC-08|Durée de conservation des journaux de décision et des<br>changements.|
|OPEN-SEC-09|Règles de séparation des tâches et éventuels contrôles à<br>double validation.|
|OPEN-SEC-10|Besoin d’une interface d’administration dédiée ou<br>intégration à l’interface ASPEN existante.|



#### **22. Risques et mesures** 

|**Risque**|**Impact**|**Mesure**|
|---|---|---|
|Droits trop larges|Accès non autorisé|Permissions atomiques, moindre<br>privilège, portée explicite et tests.|
|Contexte fourni non fiable|Décision incorrecte|Authentifier le service appelant et<br>définir les sources de vérité.|
|Panne Security Service|Indisponibilité d’opérations métier|Fail closed, timeouts maîtrisés,<br>supervision et capacité de reprise.|
|||Définir TTL/invalidation ; éviter cache|
|Cache obsolète|Droits révoqués encore utilisables|pour actions sensibles tant que non<br>arbitré.|
|||Contrats distincts :|
|Confusion Keycloak/Security|Duplication des responsabilités|JWT/authentification d’un côté,<br>décisions métier de l’autre.|
|Dérive du catalogue|Permissions incohérentes entre<br>services|Catalogue versionné et gouvernance<br>centralisée.|
|Audit incomplet|Difficulté d’investigation|Journaliser changements et<br>décisions avec corrélation.|



#### **23. Definition of Done** 

- Les responsabilités de Security Service sont séparées de Keycloak, Identity et Project Management. 

- Les endpoints sont protégés par validation JWT et authentification interservices. 

- Le catalogue initial des permissions et les règles Owner/Admin sont validés. 

- Les API de gestion des rôles, permissions et affectations sont opérationnelles. 

- L’API de décision retourne ALLOW/DENY de manière déterministe et fail closed. 

- Les portées organisation/projet sont testées contre les accès croisés. 

- Les modifications et décisions sensibles sont auditées. 

- Les migrations Flyway et les tests PostgreSQL/Testcontainers sont réussis. 

ASPEN — Security Service | Version 1.0 | 13 

ASPEN  |  PRODUCT REQUIREMENTS DOCUMENT 

- Les contrats OpenAPI et le guide d’intégration sont disponibles. 

- Les points ouverts bloquants sont arbitrés et documentés. 

#### **Annexe A — Flux d’autorisation type** 

1. Le frontend envoie une requête métier avec le JWT Keycloak. 

2. Project Management Service valide localement signature, issuer, audience et expiration. 

3. Project Management Service identifie l’acteur à partir du JWT validé et prépare le contexte fiable de la ressource. 

4. Project Management Service appelle Security Service via REST/JSON avec son identité technique et le contexte utilisateur nécessaire. 

5. Security Service authentifie le client appelant, vérifie la cohérence de l’acteur et évalue les rôles, permissions, portée et politiques. 

6. Security Service retourne ALLOW ou DENY avec decisionId et reasonCode. 

7. Project Management Service exécute l’opération uniquement en cas de ALLOW ; sinon il refuse la requête. 

8. En cas de timeout, panne ou réponse invalide de Security Service, Project Management Service refuse l’opération protégée. 

#### **Annexe B — Glossaire** 

|**Terme**|**Définition**|
|---|---|
|Authentification|Vérification de l’identité de l’utilisateur, assurée par<br>Keycloak.|
|Autorisation|Décision déterminant si une action sur une ressource est<br>permise.|
|RBAC|Contrôle d’accès basé sur les rôles.|
|ABAC|Contrôle d’accès basé sur des attributs de sujet,<br>ressource,action et contexte.|
|Permission|Droit atomique sur une action ou capacité.|
|Portée|Périmètre auquel un droit s’applique.|
|Fail closed|Refuser l’accès en cas d’incertitude ou d’échec du<br>contrôle obligatoire.|
|Client Credentials|Flux OAuth 2.0 permettant à un service de s’authentifier<br>techniquement.|
|Decision ID|Identifiant permettant de tracer une décision<br>d’autorisation.|



#### **Annexe C — Note de validation** 

Ce PRD formalise le périmètre fonctionnel et technique de Security Service sur la base des décisions ASPEN connues. Les matrices détaillées de rôles/permissions, les règles Owner-only, les contrats de contexte, les audiences et la politique de cache restent à arbitrer avant leur implémentation. Les exemples de permissions et de routes sont des propositions de conception, non des contrats déjà validés. 

ASPEN — Security Service | Version 1.0 | 14 

