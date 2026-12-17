package fr.ece.security_service.context.services.providers;

import fr.ece.security_service.context.dtos.response.AuthenticatedContextResponse;
import fr.ece.security_service.context.services.AuthenticatedContextService;
import java.util.Collection;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * Implementation du contexte courant : contexte transitoire, sans persistance (aucune entite ni
 * migration). Les autorites sont normalisees (valeurs non vides, distinctes, triees) pour un
 * contrat stable et reutilisable par le frontend.
 */
@Service
public class AuthenticatedContextServiceProvider implements AuthenticatedContextService {

  @Override
  public AuthenticatedContextResponse current(
      String subject, String issuer, Collection<String> authorities) {
    List<String> normalized =
        authorities == null
            ? List.of()
            : authorities.stream().filter(StringUtils::hasText).distinct().sorted().toList();
    return new AuthenticatedContextResponse(subject, issuer, normalized);
  }
}
