package fr.ece.security_service.assignment.entities;

/**
 * Etat d'une affectation de role (SEC-F-004, R21). Aucune suppression physique : une affectation
 * retiree est desactivee (INACTIVE).
 */
public enum AssignmentState {
  ACTIVE,
  INACTIVE
}
