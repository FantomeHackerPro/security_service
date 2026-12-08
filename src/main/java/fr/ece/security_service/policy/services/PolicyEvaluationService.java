package fr.ece.security_service.policy.services;

import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.dtos.response.PolicyEvaluationResponse;
import java.util.Map;

/**
 * Contrat du moteur d'evaluation des politiques (SEC-F-008 ; DEC-S8-01/02/03/04). Consomme par le
 * module decision, qui n'a jamais acces au repository des politiques (R5). <b>Restriction seule</b>
 * : une politique ne peut que refuser un droit accorde par le RBAC (DEC-S8-02), jamais l'accorder.
 */
public interface PolicyEvaluationService {

  /**
   * Evalue les politiques {@code ACTIVE} applicables a la cible (portee {@code PLATFORM} ou
   * identique a la portee demandee) et dont la regle correspond a l'action et au contexte.
   *
   * @param action code atomique de l'action demandee
   * @param scopeType portee de la cible ({@code PLATFORM} par defaut si nulle)
   * @param scopeId identifiant de portee (nul pour {@code PLATFORM})
   * @param context contexte fiable complementaire (jamais nul cote moteur)
   * @return l'effet restrictif et l'empreinte des politiques correspondantes (DEC-S8-04)
   */
  PolicyEvaluationResponse evaluate(
      String action, ScopeType scopeType, String scopeId, Map<String, String> context);
}
