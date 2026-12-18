

## ASPEN — DOCUMENT DE SPÉCIFICATION FONCTIONNELLE
Document de travail — à valider avec les contrats d’API et les environnements
## ASPEN
## INTÉGRATION KEYCLOAK — SECURITY SERVICE
Intégration Keycloak ciblée sur un microservice ASPEN
PRD-ASPEN-KC-SEC-001 | Version 1.0 | 10 décembre 2026

## ASPEN — DOCUMENT DE SPÉCIFICATION FONCTIONNELLE
Document de travail — à valider avec les contrats d’API et les environnements
- Objet et fondement
Ce document définit l’intégration du realm Keycloak aspen au Security Service. Il a été élaboré après inspection
du dépôt livré dans l’archive correspondante, et distingue les éléments déjà présents des travaux à finaliser.
Règle d’architecture commune : Keycloak authentifie et émet les JWT ; chaque API ASPEN agit comme OAuth2
Resource Server et valide localement le token à partir du JWKS. Les rôles Keycloak ne remplacent pas les
permissions métier ASPEN.
- État constaté dans le dépôt
Le dépôt contient JwtConfig, JwtProperties, SecurityConfig, KeycloakJwtGrantedAuthoritiesConverter,
JwtClaimMapping, RestAuthenticationEntryPoint et RestAccessDeniedHandler.
Les propriétés JWT sont définies par configuration et la sécurité Spring agit comme Resource Server ; les
routes publiques sont séparées des routes authentifiées.
Le service gère les rôles, permissions, affectations et audits de décisions/changements dans sa propre base
security_db.
Le dépôt frontend et le guide Keycloak décrivent un client security-service comme ressource/audience,
mais les noms et la configuration du client doivent être alignés avec l’export réel du realm.
Les permissions métier sont gérées par Security Service ; les rôles techniques Keycloak ne doivent pas être
utilisés comme remplacement du modèle de permissions.
## 3. Objectifs
Accepter uniquement les access tokens signés par le realm ASPEN attendu.
Valider signature, issuer, audience, expiration et claims obligatoires.
Gérer les erreurs d’authentification de manière uniforme et sans fuite d’information.
Ne jamais accéder directement à la base PostgreSQL de Keycloak.
Documenter les paramètres et tests par environnement.
- Contrat JWT commun ASPEN
Issuer : URL exacte du realm, configurable par environnement.
JWKS : endpoint /protocol/openid-connect/certs du realm ; cache et rotation des clés à prendre en charge.
Audience : audience propre au service, distincte pour éviter qu’un token destiné à une API soit accepté par
une autre.
Claims de base : sub obligatoire ; sid utile à Identity pour les sessions ; email et preferred_username pour
les usages d’affichage.
L’identifiant métier ASPEN est user_identity.id (UUID) ; sub est l’identifiant Keycloak et doit être résolu par
Identity lorsque le service a besoin de l’identifiant ASPEN.
Les rôles realm_access.roles et scopes Keycloak ne sont pas la source des autorisations métier.
- Flux d’intégration
Le frontend transmet à Security un access token Keycloak pour les endpoints autorisés. Security valide
localement le token, identifie le sujet et évalue la permission demandée à partir de son modèle interne (rôles,
permissions, portées et politiques). Project Management et Identity peuvent appeler les endpoints de décision

## ASPEN — DOCUMENT DE SPÉCIFICATION FONCTIONNELLE
Document de travail — à valider avec les contrats d’API et les environnements
avec une identité de service distincte. Keycloak fournit l’authentification du client technique si le mode Client
Credentials est retenu ; il ne décide pas de l’autorisation métier ASPEN.
- Exigences fonctionnelles
IDPrioritéExigence
KC-SEC-001Must
Valider localement les JWT avec
l’issuer exact du realm aspen, la
signature JWKS, l’expiration et
l’audience dédiée aspen-security-
api.
KC-SEC-002Must
Ne pas exposer de login, mot de
passe ou session
d’authentification dans Security
Service ; il reste un Resource
Server et moteur d’autorisation.
KC-SEC-003Must
Mapper sub comme sujet
Keycloak authentifié sans le
confondre avec l’identifiant
métier ASPEN.
KC-SEC-004Must
Utiliser les
rôles/permissions/affectations
stockés dans security_db comme
source de décision métier.
KC-SEC-005Must
Ne pas convertir
automatiquement
realm_access.roles en permissions
métier ; toute correspondance
technique éventuelle doit être
explicitement définie.
KC-SEC-006Must
Exposer les décisions
d’autorisation uniquement aux
consommateurs authentifiés et
autorisés selon le contrat
interservices.
KC-SEC-007Must
Conserver l’audit de décision avec
acteur, permission, ressource,
résultat et correlation ID sans
conserver le JWT complet.
KC-SEC-008Must
Rejeter un token valide mais
destiné à une autre audience.
KC-SEC-009Must
Échouer de manière fermée
lorsque le contexte d’identité ou
les données nécessaires à la
décision sont absents ou non
fiables.
KC-SEC-010Must
Ne jamais appeler la base
Keycloak ; utiliser uniquement

## ASPEN — DOCUMENT DE SPÉCIFICATION FONCTIONNELLE
Document de travail — à valider avec les contrats d’API et les environnements
discovery/JWKS pour valider les
tokens.
- Exigences techniques et sécurité
Le dépôt contient déjà des classes de validation et de conversion JWT ; le travail doit vérifier leur
cohérence avec la propriété issuer, audience et jwk-set-uri et non ajouter un deuxième mécanisme
concurrent.
Les audiences propres au service sont proposées dans le contrat transversal comme aspen-security-api ; le
realm doit émettre cette audience dans aud et la configuration doit la vérifier strictement.
Les endpoints de décision interservices doivent être protégés contre l’appel anonyme ; le client technique
doit présenter un token de service et le service doit vérifier son identité/portée selon le contrat choisi.
Le dépôt PM configure SECURITY_CLIENT_MODE et Client Credentials pour appeler Security ; le contrat
d’endpoint diffère selon les documents (ex. /api/v1/authorize vs /api/v1/decisions). Harmoniser chemin,
DTO, décision et audience avant activation du mode réel.
Les rôles Keycloak security.role.* figurant dans certains guides sont signalés comme hypothèses ; ne pas les
activer sans matrice de permissions validée.
- Tests et critères d’acceptation
Token valide du realm aspen et de l’audience attendue accepté.
Token absent, malformé, signature invalide, issuer incorrect, audience incorrecte ou expiré rejeté en 401.
Rotation JWKS et indisponibilité JWKS testées ; aucune acceptation permissive en cas d’échec de
vérification.
CORS, HTTPS hors local, absence de secrets/tokens dans les logs vérifiés.
Tests d’intégration automatisés exécutés dans le pipeline du service.
- Paramètres et points ouverts
Issuer, JWKS URI, audience et URLs exactes pour local/test/staging/production.
Convention finale de claims et audiences avec Keycloak realm export.
Durées access/refresh token, stratégie de révocation et tolérance à l’indisponibilité.
Gestion des rôles techniques et des permissions métier sans duplication.
Contrats REST interservices et scopes Client Credentials à confirmer selon les services.