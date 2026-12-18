package fr.ece.security_service.indicator.services;

import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse;

/**
 * Contrat du module indicator: instantane en lecture seule de la posture de securite (volumes de
 * gouvernance par etat et repartition des decisions). Aucune donnee sensible exposee.
 */
public interface SecurityIndicatorService {

  /** Indicateurs agreges: volumes de gouvernance par etat et repartition ALLOW/DENY. */
  SecurityIndicatorsResponse indicators();
}
