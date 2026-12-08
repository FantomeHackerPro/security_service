package fr.ece.security_service.permission.entities;

/**
 * Criticite d'une permission (PRD §14 : le catalogue porte une criticite). Enum technique propre au
 * module : sert a distinguer les droits sensibles (moindre privilege, revue de gouvernance).
 */
public enum PermissionCriticality {
  LOW,
  MEDIUM,
  HIGH,
  CRITICAL
}
