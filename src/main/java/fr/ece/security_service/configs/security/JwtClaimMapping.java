package fr.ece.security_service.configs.security;

import fr.ece.security_service.configs.DecisionProperties;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Extraction des claims utiles a l'autorisation: {@code sub} identifie l'acteur, {@code azp}/{@code
 * client_id} identifient le service appelant et {@code account_status} porte le statut du compte
 * (noms parametrables via {@code security.decision.*}).
 */
@Component
public class JwtClaimMapping {

  /** Repli standard du claim portant l'identifiant du client appelant. */
  public static final String CLIENT_ID_CLAIM = "client_id";

  private final DecisionProperties decisionProperties;

  public JwtClaimMapping(DecisionProperties decisionProperties) {
    this.decisionProperties = decisionProperties;
  }

  /** Identifiant ASPEN de reference de l'acteur ({@code sub}). */
  public String subject(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }

  /** Service appelant: claim configure ({@code azp} par defaut), repli {@code client_id}. */
  public String clientService(Jwt jwt) {
    if (jwt == null) {
      return null;
    }
    String clientService = jwt.getClaimAsString(decisionProperties.clientServiceClaim());
    if (!StringUtils.hasText(clientService)) {
      clientService = jwt.getClaimAsString(CLIENT_ID_CLAIM);
    }
    return clientService;
  }

  /** Statut du compte ASPEN tel que transmis par claim ({@code account_status}). */
  public String accountStatus(Jwt jwt) {
    return jwt == null ? null : jwt.getClaimAsString(decisionProperties.accountStatusClaim());
  }
}
