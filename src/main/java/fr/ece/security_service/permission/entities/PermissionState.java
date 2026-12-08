package fr.ece.security_service.permission.entities;

/**
 * Etat d'une permission (SEC-F-002). Une permission referencee n'est jamais supprimee physiquement
 * (R21) : elle est desactivee ({@link #INACTIVE}) puis reactivee au besoin.
 */
public enum PermissionState {
  ACTIVE,
  INACTIVE
}
