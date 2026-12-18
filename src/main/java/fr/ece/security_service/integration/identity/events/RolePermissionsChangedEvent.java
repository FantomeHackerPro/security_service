package fr.ece.security_service.integration.identity.events;

import java.util.UUID;

/** Evenement: les permissions d'un role ont pu changer (grant/revoke/state). */
public record RolePermissionsChangedEvent(UUID roleId) {}
