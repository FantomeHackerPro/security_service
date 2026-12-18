package fr.ece.security_service.audit.entities;

/**
 * Nature d'un signal de securite federe. Chaque valeur correspond a une source de signal existante:
 * un changement de droits ({@code security_change_audit}) ou une decision d'autorisation ({@code
 * authorization_decision_audit}). Aucune source nouvelle n'est creee.
 */
public enum SecuritySignalType {
  /** Changement de droits (role, permission, politique, affectation). */
  ACCESS_CHANGE,
  /** Decision d'autorisation sensible, y compris les refus. */
  AUTHORIZATION_DECISION
}
