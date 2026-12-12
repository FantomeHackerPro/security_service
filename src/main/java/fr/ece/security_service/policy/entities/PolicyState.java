package fr.ece.security_service.policy.entities;

/**
 * Etat d'une politique. Une politique est creee a l'etat {@link #DRAFT}, puis activee ({@link
 * #ACTIVE}) ou desactivee ({@link #INACTIVE}). Aucune suppression physique : le changement d'etat
 * remplace la suppression.
 */
public enum PolicyState {
  DRAFT,
  ACTIVE,
  INACTIVE
}
