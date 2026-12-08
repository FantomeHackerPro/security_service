package fr.ece.security_service.permission.dtos.request;

import fr.ece.security_service.permission.entities.PermissionState;
import jakarta.validation.constraints.NotNull;

/**
 * Demande de changement d'etat d'une permission (SEC-F-002, R21 : desactivation, jamais de DELETE).
 */
public record PermissionStateChangeRequest(@NotNull PermissionState state) {}
