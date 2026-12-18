package fr.ece.security_service.integration.identity.dtos.response;

/** Resultat d'une resynchronisation globale des claims {@code permissions}. */
public record PermissionsResyncResponse(int subjects, int published, int failed) {}
