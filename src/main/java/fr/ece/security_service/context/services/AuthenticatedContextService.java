package fr.ece.security_service.context.services;

import fr.ece.security_service.context.dtos.response.AuthenticatedContextResponse;
import java.util.Collection;

/**
 * Contrat du module context : expose le contexte d'authentification courant, derive exclusivement
 * d'un token deja valide (SEC-M03). Les valeurs proviennent de l'authentification, jamais du corps
 * de la requete (R18).
 */
public interface AuthenticatedContextService {

  /**
   * Construit le contexte courant a partir des informations extraites d'un token valide.
   *
   * @param subject sujet du token (claim {@code sub})
   * @param issuer emetteur du token valide (claim {@code iss})
   * @param authorities autorites effectives derivees du token
   * @return contexte courant, sans token brut
   */
  AuthenticatedContextResponse current(
      String subject, String issuer, Collection<String> authorities);
}
