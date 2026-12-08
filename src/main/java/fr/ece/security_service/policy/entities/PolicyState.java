package fr.ece.security_service.policy.entities;

/**
 * Etat d'une politique (SEC-F-020, DEC-POLICY-04). Une politique est creee a l'etat {@link #DRAFT},
 * puis activee ({@link #ACTIVE}) ou desactivee ({@link #INACTIVE}). Aucune suppression physique
 * (R21) : le changement d'etat remplace la suppression.
 */
public enum PolicyState {
  DRAFT,
  ACTIVE,
  INACTIVE
}
