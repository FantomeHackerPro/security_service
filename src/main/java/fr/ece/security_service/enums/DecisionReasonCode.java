package fr.ece.security_service.enums;

/**
 * Codes fonctionnels stables accompagnant une decision d'autorisation. Enum technique: les valeurs
 * sont exposees telles quelles dans la reponse et l'audit; elles ne divulguent aucune regle interne
 * confidentielle.
 */
public enum DecisionReasonCode {
  /** Permission detenue dans la portee demandee: acces accorde. */
  ALLOWED,
  /** L'acteur ne detient pas la permission demandee dans la portee cible. */
  MISSING_PERMISSION,
  /** L'action demandee n'existe pas dans le catalogue des permissions. */
  UNKNOWN_ACTION,
  /** Portee incoherente (ex. `scope_id` fourni pour `PLATFORM`, ou absent hors `PLATFORM`). */
  INCOHERENT_SCOPE,
  /** Le compte de l'acteur est transmis/confirme comme non actif. */
  ACCOUNT_INACTIVE,
  /** Le statut du compte n'a pas pu etre confirme pour une action sensible: fail-closed. */
  ACCOUNT_STATUS_UNAVAILABLE,
  /**
   * Une politique applicable correspond et refuse l'acces (deny-overrides,: le droit etait accorde
   * par le RBAC mais restreint par la politique.
   */
  POLICY_DENIED
}
