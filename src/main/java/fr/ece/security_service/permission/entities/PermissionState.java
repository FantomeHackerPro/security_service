package fr.ece.security_service.permission.entities;

/**
 * Etat d'une permission. Une permission referencee n'est jamais supprimee physiquement : elle est
 * desactivee ({@link #INACTIVE}) puis reactivee au besoin.
 */
public enum PermissionState {
  ACTIVE,
  INACTIVE
}
