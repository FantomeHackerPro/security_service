package fr.ece.security_service.session.services;

import fr.ece.security_service.session.dtos.response.SessionResponse;
import java.util.List;

/** Consultation et deconnexion des sessions Keycloak de l'utilisateur authentifie. */
public interface SessionService {

  /** Sessions actives du sujet donne (identifiant issu du token, jamais du corps). */
  List<SessionResponse> list(String subject);

  /** Demande la deconnexion a l'autorite Keycloak (aucune revocation immediate garantie). */
  void logout(String subject);
}
