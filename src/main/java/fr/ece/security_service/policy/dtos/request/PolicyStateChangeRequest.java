package fr.ece.security_service.policy.dtos.request;

import fr.ece.security_service.policy.entities.PolicyState;
import jakarta.validation.constraints.NotNull;

/** Demande de changement d'etat d'une politique (SEC-F-020, R21). */
public record PolicyStateChangeRequest(@NotNull PolicyState state) {}
