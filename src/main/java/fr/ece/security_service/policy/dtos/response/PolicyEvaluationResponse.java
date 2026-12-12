package fr.ece.security_service.policy.dtos.response;

/**
 * Resultat de l'evaluation des politiques pour une demande d'autorisation. Objet interne echange
 * entre le module policy et le module decision: jamais expose en HTTP.
 *
 * @param denied vrai si au moins une politique correspondante a un effet {@code DENY}
 *     (deny-overrides); le RBAC reste la condition necessaire
 * @param policyVersion empreinte deterministe des politiques correspondantes, ou {@code null} si
 *     aucune ne correspond
 */
public record PolicyEvaluationResponse(boolean denied, String policyVersion) {}
