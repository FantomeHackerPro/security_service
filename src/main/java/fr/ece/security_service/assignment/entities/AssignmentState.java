package fr.ece.security_service.assignment.entities;

/**
 * Etat d'une affectation de role. Aucune suppression physique: une affectation retiree est
 * desactivee (INACTIVE).
 */
public enum AssignmentState {
  ACTIVE,
  INACTIVE
}
