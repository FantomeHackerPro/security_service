package fr.ece.security_service.role.dtos.request;

import fr.ece.security_service.role.entities.RoleState;
import jakarta.validation.constraints.NotNull;

/** Demande de changement d'etat d'un role (SEC-F-001, R21). */
public record RoleStateChangeRequest(@NotNull RoleState state) {}
