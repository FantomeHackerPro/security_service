package fr.ece.security_service.audit.entities;

/** Nature d'un changement de droits trace (SEC-F-014). Enum technique propre au module audit. */
public enum ChangeType {
  CREATION,
  UPDATE,
  ASSIGNMENT,
  REVOCATION,
  DEACTIVATION
}
