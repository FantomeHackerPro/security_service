package fr.ece.security_service.assignment.dtos.request;

import fr.ece.security_service.assignment.entities.AssignmentState;
import jakarta.validation.constraints.NotNull;

/** Demande de changement d'etat d'une affectation de role (SEC-F-004, R21). */
public record AssignmentStateChangeRequest(@NotNull AssignmentState state) {}
