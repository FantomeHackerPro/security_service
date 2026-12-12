package fr.ece.security_service.integration.identity.events;

/** Evenement: les permissions effectives d'un sujet ont pu changer. */
public record SubjectPermissionsChangedEvent(String subjectId) {}
