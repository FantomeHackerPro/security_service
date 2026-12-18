package fr.ece.security_service.indicator.dtos.response;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Instantane de la posture de securite: volumes de gouvernance (permissions, roles, affectations,
 * politiques) par etat et repartition des decisions d'autorisation journalisees. Lecture seule,
 * aucune donnee sensible (ni identite d'acteur, ni secret, ni token).
 */
@Schema(name = "SecurityIndicatorsResponse", description = "Indicateurs agreges de securite")
public record SecurityIndicatorsResponse(
    @Schema(description = "Permissions du catalogue") StateCounts permissions,
    @Schema(description = "Roles") StateCounts roles,
    @Schema(description = "Affectations de roles") StateCounts assignments,
    @Schema(description = "Politiques d'autorisation") PolicyStateCounts policies,
    @Schema(description = "Decisions d'autorisation journalisees") DecisionCounts decisions) {

  /** Comptage par etat pour les ressources a deux etats (actif/inactif). */
  @Schema(name = "StateCounts", description = "Comptage par etat (total/actif/inactif)")
  public record StateCounts(long total, long active, long inactive) {}

  /** Comptage des politiques par etat (brouillon/actif/inactif). */
  @Schema(name = "PolicyStateCounts", description = "Comptage des politiques par etat")
  public record PolicyStateCounts(long total, long draft, long active, long inactive) {}

  /** Repartition des decisions d'autorisation journalisees. */
  @Schema(name = "DecisionCounts", description = "Repartition ALLOW/DENY des decisions")
  public record DecisionCounts(long allow, long deny) {}
}
