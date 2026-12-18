# PRD MVP 02 — Security Service ASPEN
Version 1.0 — aspen-security-service — Port 8081.

## 1. Mission
Centraliser la gouvernance de sécurité et les décisions transversales indispensables du MVP, sans devenir un fournisseur d'identité ou un point de passage imposé à chaque requête. Authentification native Keycloak ; Security peut exposer le contexte ou une entrée d'authentification dédiée intégrée à OIDC, sans capturer les mots de passe. Les trois services gardent leur validation JWT locale. Project Management est autorité sur les droits organisationnels. Référentiel : 00_GUIDE_COMMUN.md et décisions SEC-01.

## 2. MoSCoW
| ID | Priorité | Fonction et résultat attendu |
|---|---|---|
| SEC-M01 | M | Spring Boot démarre sur 8081, profil local contrôlé et health minimal. |
| SEC-M02 | M | Intégration OIDC Keycloak realm aspen ; accès protégé via Resource Server JWT, contrôle cryptographique et des claims. |
| SEC-M03 | M | Contexte authentifié courant (sub/issuer, droits transversaux utiles) obtenu depuis un token validé ; contrat réutilisable par frontend. |
| SEC-M04 | M | Politique deny by default, autorisations transversales et séparation des identités techniques/utilisateurs ; contrôle des MFA/restrictions déjà applicables. |
| SEC-M05 | M | Configuration CORS explicite, protection des endpoints, réponses 401/403/503 appropriées ; aucun secret ou token journalisé. |
| SEC-M06 | M | Intégrations indispensables et refus sûr en cas d'autorité indisponible ; pas de fail-open ; sécurité locale dans Identity/Project même sans appel à Security. |
| SEC-M07 | M | Tests ciblés de JWT valide/invalide/expiré/mauvaise audience, refus de droit, trace minimale des opérations de sécurité. |
| SEC-S01 | S | Consultation utilisateur des sessions Keycloak et déconnexion contextualisée si contrat natif déjà intégré. |
| SEC-S02 | S | Journal des décisions simple, avec corrélation et droits d'accès, si infrastructure déjà présente. |
| SEC-S03 | S | Gestion ciblée d'une restriction ou révocation si autorités et enforcement existent et sont qualifiés. |
| SEC-C01 | C | Dashboard/indicateurs de sécurité et documentation d'administration. |
| SEC-C02 | C | Notifications sécurité et fédération de signaux existants. |
| SEC-W01 | W | Nouveau moteur dynamique de politiques, risque adaptatif, orchestration distribuée avancée, registre JWT global, service mesh/Kafka/Redis imposés, HA multi-cluster. |

## 3. Exigences et règles de gestion
SEC-R01. L'authentification repose sur Keycloak ; ne jamais accepter un token obtenu d'un issuer arbitraire, un ID token, ni simplement décoder un JWT sans vérifier la signature. Valider algorithme autorisé, issuer, audience, temps et type/profil attendu. Les mécanismes de révocation/restriction existants restent actifs.
SEC-R02. Les décisions viennent du contexte authentifié, pas de userId, rôle ou orgId fourni par le client. Contrôles explicites par opération ; endpoints non classifiés refusés.
SEC-R03. Si une décision nécessite l'état courant d'une restriction ou d'un droit d'organisation, consulter l'autorité ou la projection qualifiée selon politique. Si information obligatoire absente/indéterminée, refuser l'opération ou répondre 503, jamais autoriser par défaut. Ne pas construire une projection nouvelle pour la démo si le flux peut utiliser l'autorité directe existante.
SEC-R04. Ne pas réimplémenter le modèle organisationnel dans Security ; vérifier l'autorité de Project Management et Identity lorsque la décision l'exige. Les appels délégués utilisent identité technique distincte et preuve utilisateur ciblée lorsque nécessaire.
SEC-R05. Journal structuré minimal : horodatage UTC, correlationId, référence acteur pseudonymisée si autorisée, opération, résultat et motif stable. Ni bearer tokens, ni mots de passe, ni secrets, ni payloads sensibles. La trace d'un refus ne révèle pas les ressources d'un autre tenant.
SEC-R06. Si le service porte une entrée d'authentification existante, elle oriente ou utilise le flux OIDC natif ; ne pas créer un POST login username/password transmettant les credentials à Keycloak. Logout auprès de l'autorité, sans fausse promesse de révocation immédiate.
SEC-R07. CORS = liste des origines réellement utilisées ; pas de désactivation globale de CSRF quand des sessions/cookies authentifiés sont utilisés. Pour API Bearer stateless, configurer la chaîne appropriée, distincte de toute interface navigateur à cookie.
SEC-R08. Les endpoints d'administration, health détaillée, metrics et OpenAPI sensibles ne sont pas accessibles anonymement. Démo locale : exposer uniquement les surfaces nécessaires.
SEC-R09. MFA des comptes privilégiés et fraîcheur déjà requise ne sont pas contournées. Une action interdite pour la démo est reportée plutôt que d'affaiblir un invariant.

## 4. Modèle logique minimal, non prescriptif
| Concept | Champs utiles et autorité |
|---|---|
| AuthenticatedContext (transitoire) | issuer, subject, client/audience, authorities pertinentes, assurance si vérifiable ; dérivé du token et des preuves nécessaires |
| SecurityDecision (transitoire) | action, scope, résultat ALLOW/DENY/INDETERMINATE, motif, correlationId, version politique si disponible |
| SecurityAuditRecord (si persistance existante/nécessaire) | id, timestamp, actorRef, action, scopeRef, outcome, reason, correlationId ; divulgation limitée |
Ne créer aucune table pour des JWT, mots de passe ou sessions Keycloak par défaut. Si le service utilise déjà une base, garder son schéma propre et ses migrations ; un contexte JWT transitoire ne justifie pas une nouvelle entité.

## 5. Contrats candidats à rapprocher des interfaces réelles
| Méthode et chemin | Acteur | Résultat et contraintes |
|---|---|---|
| GET /actuator/health | Sonde locale | 200 UP si prêt, état minimal ; aucune info sensible. |
| GET /api/v1/security/me | Utilisateur authentifié | 200 contexte courant, sans token brut ; 401 si invalide. |
| POST /internal/v1/security/decisions | Service autorisé, uniquement si besoin réel d'un PDP existant/à compléter | Action et contexte validés, ALLOW/DENY/INDETERMINATE ; 403 appelant non habilité ; 503 si preuve essentielle inaccessible. Jamais endpoint public. |
Le endpoint /me est de sécurité, différent du profil Identity. Les paths, payloads et permissions existants priment. Pas de nouvel endpoint de token si discovery/Keycloak couvre déjà le besoin ; pas d'API d'administration nouvelle par défaut.

Exemple de DTO de contexte candidat (réponse) :
```json
{"subject":"kc-sub-fictif","issuer":"http://localhost:8080/realms/aspen","authorities":["USER"]}
```

## 6. Acceptation Must
| Test | Résultat |
|---|---|
| SEC-T01 (M01) | Démarrage reproductible sur 8081 ; health minimal OK. |
| SEC-T02 (M02/M03) | Appel /me avec access token conforme → 200, subject exact ; sans token ou invalide → 401. |
| SEC-T03 (M02/M04) | Signature altérée, expiration, issuer/audience incorrecte, ID token → refus. Token technique seul ne donne pas de droits utilisateur. |
| SEC-T04 (M04/M05) | Utilisateur non habilité reçoit 403 sur une opération protégée ; endpoint inconnu ne devient pas public ; origine interdite pas autorisée par CORS. |
| SEC-T05 (M06) | Simuler indisponibilité de la dépendance requise en test isolé : aucune décision permissive ; aucune boucle de retry. |
| SEC-T06 (M07) | Logs corrélables, aucune donnée secrète ; tests existants + ciblés passent réellement. |
| SEC-T07 (M04/M06) | Accès direct aux APIs Identity/Project sans JWT et/ou droit métier refusé ; ne pas dépendre du seul frontend/Security. |

## 7. Definition of Done
Inventaire différentiel et tables de correspondance M → fichiers/tests ; code minimal réutilisé ; config env, tests, OpenAPI actualisé si contrat touché ; procédure de démarrage ; démonstration 200/401/403 ; limites et anomalies restantes. Pas de nouvelle couche, moteur, cache, migration ou appel réseau sans besoin manifeste. Do not mark Done si résultat non exécuté.
