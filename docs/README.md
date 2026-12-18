# ASPEN — Pack PRD MVP et prompts Vibe Coding
Version 1.0 — 17/12/2026

**Objectif : démonstration fonctionnelle demain.** Ce package propose quatre dossiers ciblés, trois microservices Java et le fournisseur d'identité Keycloak. Ce n'est pas une preuve d'implémentation ni un remplacement des référentiels détaillés existants.

## Utilisation
1. Ouvre 00_GUIDE_COMMUN.md pour les ports, la sécurité, l'architecture et le parcours de démonstration.
2. Dans ton outil de Vibe Coding, ouvre le dépôt correspondant, donne-lui accès au Guide, au PRD concerné et aux documents existants, puis colle le contenu du prompt associé. Ne lui fournis pas les identifiants réels en clair.
3. Laisse l'agent inventorier l'existant et te restituer les Must déjà couverts, à qualifier ou réellement manquants. Autorise uniquement les petits changements indispensables.
4. Qualifie dans l'ordre ci-dessous, puis déroule la checklist de démo. Gèle les Should/Could/Won't tant que les Must ne fonctionnent pas.

| Ordre | Composant | Port | PRD | Prompt |
|---|---|---:|---|---|
| 1 | Keycloak | 8080 | PRD_01_KEYCLOAK.md | PROMPT_01_KEYCLOAK.md |
| 2 | Security Service | 8081 | PRD_02_SECURITY_SERVICE.md | PROMPT_02_SECURITY_SERVICE.md |
| 3 | Identity Service | 8082 | PRD_03_IDENTITY_SERVICE.md | PROMPT_03_IDENTITY_SERVICE.md |
| 4 | Project Management Service | 8083 | PRD_04_PROJECT_MANAGEMENT_SERVICE.md | PROMPT_04_PROJECT_MANAGEMENT_SERVICE.md |

Les documents Markdown sont directement indexables par un agent. Les chemins REST, modèles logiques et exemples non issus d'un contrat existant sont candidats. Aucune nouvelle infrastructure ou création automatique de tables/classes/endpoints n'est prescrite. Réutiliser les mécanismes déjà développés et préserver les contrôles de sécurité. Le moteur de simulation reste hors de ces travaux backend.

## Priorité immédiate
Chaîne de bout en bout : login → profil → organisation → projet → activités → dépendances → ressource/affectation → planning et coût/avancement → logout. Contrôler au minimum le refus des utilisateurs non habilités et la persistance.
