# ASPEN — Guide commun du MVP de démonstration
Version 1.0 — 17/12/2026 — Périmètre de réalisation proposé, à confronter à l'existant.

## 1. Objectif
Présenter demain une application web de gestion de projets fonctionnelle : un utilisateur s'authentifie, accède à son profil, sélectionne une organisation dont il est membre, crée un projet s'il en est Owner, planifie des activités, affecte une ressource et consulte le planning ainsi que les coûts estimés et l'avancement. Tout doit être réellement persistant et protégé. Ne pas développer un moteur de simulation dans ces lots backend ; montrer l'intégration de simulation seulement si elle fonctionne déjà.

MoSCoW : **M** (Must, indispensable) ; **S** (Should, si le parcours M est stable) ; **C** (Could, facultatif) ; **W** (Won't, hors de cette livraison, pas abandonné). Le but est de compléter les M manquants, pas de réécrire tous les M. Les décisions architecturales ASPEN restent en vigueur ; aucun contrôle de sécurité existant ne doit être supprimé pour accélérer la démonstration.

## 2. Architecture et ports contractuels
| Élément | Port hôte local | Autorité / rôle |
|---|---:|---|
| Keycloak | 8080 | Identités IAM, mots de passe, authentification, sessions, tokens OIDC |
| Security Service | 8081 | Politique et contrôle transversal, contexte de sécurité, intégrations IAM autorisées |
| Identity Service | 8082 | Identité applicative, profil, correspondance vérifiée avec Keycloak |
| Project Management Service | 8083 | Organisations, membres, permissions métier, projets, planning, ressources, affectations |
| PostgreSQL | Port existant (souvent 5432) | Bases/schémas et comptes isolés par domaine ; Keycloak ne partage pas les tables |
| Frontend | Port réellement utilisé à inventorier | Interface web, client OIDC, appels aux API protégées |

Dépôts existants : aspen-security-service, aspen-identity-service, aspen-project-management-service. Keycloak est une dépendance d'infrastructure et non un quatrième microservice Java à écrire. Ne pas modifier le port du frontend ou de PostgreSQL sans vérifier l'environnement.

```mermaid
flowchart TD
  U[Utilisateur] --> F[Frontend ASPEN]
  F <-->|OIDC : code + PKCE, tokens| KC[Keycloak :8080]
  F -->|Access token| S[Security :8081]
  F -->|Access token| I[Identity :8082]
  F -->|Access token| P[Project Management :8083]
  S -.->|Intégration native autorisée| KC
  I -.->|Validation JWT/JWKS| KC
  P -.->|Validation JWT/JWKS| KC
  P -.->|Contexte sécurité si requis| S
  P -.->|Résolution identité autorisée si requise| I
  I --> ID[(Données Identity)]
  P --> PM[(Données projets)]
  S --> SD[(Données Security si nécessaires)]
  KC --> KD[(Données Keycloak)]
```
Les flèches pointillées ne signifient pas création automatique d'appels réseau : réutiliser les interfaces existantes et ne contacter une autorité que si la décision le requiert. Security n'est ni un nouveau fournisseur d'identité ni un proxy forcé de tous les appels.

## 3. Conventions communes et décisions candidates
- Stack validée : Java/JDK 25, Spring Boot, Maven, Spring Security, PostgreSQL, Flyway, Actuator, REST/JSON, OpenAPI ; Docker Desktop, IntelliJ, Git. Garder les versions du dépôt et le wrapper lorsque présents ; ne pas entreprendre de mise à niveau majeure avant la présentation.
- URLs locales côté hôte : http://localhost:8080/realms/aspen (issuer candidat local à vérifier via discovery), http://localhost:8081, http://localhost:8082, http://localhost:8083. Configurer les URL par environnement. Dans des conteneurs, localhost désigne le conteneur lui-même : utiliser le DNS réseau et préserver l'issuer canonique exact émis/validé ; ne jamais désactiver son contrôle.
- Contrats REST ci-après = chemins candidats. Si un endpoint existant couvre la capacité, le conserver et documenter la correspondance. API protégées : Bearer access token, validation locale de la signature/algorithme autorisé, issuer, expiration, nbf si présent, audience attendue et profil de token ; jamais d'ID token en guise d'access token. Les rôles techniques et utilisateurs sont distincts.
- OIDC Authorization Code + PKCE S256 (client public web), state et nonce vérifiés par la bibliothèque ; pas de secret dans le frontend, pas de collecte de mot de passe par les services. Réutiliser un BFF déjà fonctionnel s'il existe. Pour la délégation interservices, preuve technique et preuve utilisateur contextualisée lorsque requise par les politiques ; un token technique seul ne confère pas les droits de l'utilisateur. Ne pas créer un appel délégué non nécessaire.
- Autorisation restrictive par défaut ; vérifications de l'organisation et de la ressource à chaque accès, jamais sur le seul orgId envoyé par le client. Les rôles globaux Keycloak ne remplacent pas les permissions d'une organisation.
- MFA existant/obligatoire des comptes privilégiés, fraîcheur et confinement restent appliqués. La déconnexion native termine la session courante mais un JWT signé déjà émis peut rester utilisable jusqu'à expiration si aucune restriction résiduelle n'est appliquée : ne jamais promettre une révocation immédiate non prouvée.
- 400 validation, 401 authentification absente/invalide, 403 refus d'action autorisée par contrat, 404 ressource inexistante ou dissimulée selon politique, 409 conflit métier, 503 dépendance indispensable indisponible. Réutiliser le format d'erreur existant, sans stacktrace ni secrets. Un service indisponible ne doit jamais provoquer une autorisation par défaut.
- Un seul propriétaire par donnée, références par identifiants stables, aucune jointure SQL interservice, aucune copie des credentials Keycloak. Flyway : migrations additives versionnées, ne pas éditer une migration appliquée ni supprimer de données. Le modèle JPA valide le schéma.
- Exécuter uniquement sur données fictives et environnement local/test isolé. Secrets en variables d'environnement ou mécanisme existant, jamais en Git/log. HTTP seulement pour boucle locale de démonstration ; TLS hors local.

## 4. Ordre de réalisation et jalons
0. Baseline : git status, branches/commits, versions, Maven, configuration active, migrations, tests, endpoints OpenAPI et client frontend. Repérer les ports et dépendances réels. Démarrer l'existant si autorisé, collecter les résultats (sans secrets).
1. PostgreSQL + Keycloak : realm aspen, comptes fictifs, clients, rôles, audiences, login et logout.
2. Security : démarrage, JWT accepté/refusé, contexte courant, contrôles d'accès réutilisables.
3. Identity : profil courant lié au sub et issuer vérifiés, persistance, isolation.
4. Project Management : organisation et Owner, projet, activités, dépendances, ressources, affectation, planning.
5. Intégration : connecter le frontend aux contrats existants, exécuter le parcours, tests négatifs, redémarrage et vérification de la persistance.
6. Seulement après PASS réel des M : traiter les Should rapides sans risque. Geler les changements non indispensables.

Le démarrage local des services Java peut se faire depuis leur dépôt dans IntelliJ ou via le wrapper Maven (`mvnw.cmd spring-boot:run` sous Windows s'il existe). Utiliser le profil et les variables effectivement supportés. Ne pas imposer Docker Compose si les services fonctionnent déjà autrement. Contrôler les health checks existants, par exemple /actuator/health ; n'exposer publiquement que l'état minimal.

## 5. Parcours de démonstration reproductible
Préparer hors caméra trois comptes fictifs : Owner d'une organisation de démonstration, membre de la même organisation sans droit de création de projet et utilisateur externe sans appartenance. Vérifier MFA pour les comptes concernés. Les comptes sont créés par la voie contrôlée existante.
1. Ouvrir l'interface, se connecter via Keycloak et afficher le profil.
2. Sélectionner l'organisation ; en tant qu'Owner, créer « Site vitrine » (exemple fictif, EUR).
3. Créer trois activités : Cadrage (jours 1–2), Développement (jours 3–5), Recette (jours 6–7). Exemple en dates calendaires : 18–19, 20–22, 23–24 décembre 2026 ; les jours sont inclusifs dans la proposition MVP. Lier Cadrage → Développement → Recette en Finish-to-Start.
4. Créer une ressource humaine « Développeur », tarif de 50 EUR/h ; affecter 8 h à Développement : coût estimé de 400 EUR. Marquer Cadrage à 100 % ; pour la proposition de calcul pondéré par durée, avancement du projet ≈ 28,57 % (2 jours sur 7). Les heures d'affectation sont indépendantes de la durée calendaire.
5. Afficher la liste des activités, le planning (Gantt simple si disponible, sinon dates/chronologie honnêtement présentées), le coût et l'avancement. Recharger la page ; vérifier la persistance.
6. Montrer un refus de création avec le membre et l'impossibilité d'accès par l'utilisateur externe ; vérifier un rejet d'un JWT absent/invalide. Essayer un lien cyclique ; vérifier le rejet.
7. Se déconnecter via Keycloak. Montrer le retour à l'écran de connexion. Si une simulation autonome existe déjà, elle peut être déclenchée sur une copie de projet sans modifier la source ; sinon annoncer cette fonctionnalité comme restante.

## 6. Checklist de sortie
- [ ] Quatre composants disponibles, ports conformes, accès base OK.
- [ ] Login/logout natifs, aucun contournement de JWT/MFA ; contrôles côté serveur.
- [ ] Profil courant et séparation des utilisateurs.
- [ ] Organisation + Owner, création projet, activités, liens, ressource et affectation persistants.
- [ ] Planning et indicateurs calculés à partir des données réelles ; aucun résultat fictif.
- [ ] Tests de non-régression existants et tests ciblés réussis, ou anomalies explicitement consignées.
- [ ] Démarrage/rechargement reproductibles, secrets absents du dépôt, rollback non destructif documenté.
- [ ] Si un Must n'est pas PASS, annoncer la limitation ou utiliser une vidéo d'une exécution réellement réussie, jamais simuler le succès.

## 7. Références et limites
Référentiels ASPEN déjà produits dans l'espace de travail : ASPEN_PRD_Keycloak_Global_v1.0.0-rc1.md, ASPEN_SEC01_PROD-SEC01-04_Referentiel_Architectural_v0.1.0/AGENTS.md, KC-09 consolidé v0.4.0 et validations utilisateur. Ils guident la gouvernance, mais ne constituent pas une preuve d'implémentation. En cas d'ambiguïté, demander un arbitrage ; les nouveaux ports explicitement confirmés priment sur les anciens exemples.
Références techniques consultées : [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [Keycloak OIDC](https://www.keycloak.org/securing-apps/oidc-layers), [Spring Security Resource Server JWT](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html), [Spring Boot OAuth2](https://docs.spring.io/spring-boot/reference/security/oauth2.html). Qualifier la version réellement installée.
Les PRD et prompts sont des propositions ciblées, non un audit des dépôts. Les chemins REST, modèles logiques, conventions de calcul et noms de clients non déjà validés sont candidats. Aucune création automatique de tables, endpoints ou composants n'est mandatée ; inspections et adaptations minimales obligatoires.
