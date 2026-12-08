package fr.ece.security_service.enums;

/**
 * Codes fonctionnels stables accompagnant une decision d'autorisation (SEC-F-017, PRD §9.2). Enum
 * technique : les valeurs sont exposees telles quelles dans la reponse et l'audit ; elles ne
 * divulguent aucune regle interne confidentielle.
 */
public enum DecisionReasonCode {
  /** Permission detenue dans la portee demandee : acces accorde. */
  ALLOWED,
  /** L'acteur ne detient pas la permission demandee dans la portee cible (SEC-F-007). */
  MISSING_PERMISSION,
  /** L'action demandee n'existe pas dans le catalogue des permissions (SEC-F-007, AT-SEC-004). */
  UNKNOWN_ACTION,
  /**
   * Portee incoherente (ex. `scope_id` fourni pour `PLATFORM`, ou absent hors `PLATFORM`) ; R16.
   */
  INCOHERENT_SCOPE,
  /** Le compte de l'acteur est transmis/confirme comme non actif (SEC-F-021). */
  ACCOUNT_INACTIVE,
  /** Le statut du compte n'a pas pu etre confirme pour une action sensible : fail-closed. */
  ACCOUNT_STATUS_UNAVAILABLE,
  /**
   * Une politique applicable correspond et refuse l'acces (deny-overrides, DEC-S8-02) : le droit
   * etait accorde par le RBAC mais restreint par la politique.
   */
  POLICY_DENIED
}
