package fr.ece.security_service.configs.security;

import fr.ece.security_service.configs.DecisionProperties;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Mapping commun et documente des claims d'identite du JWT Keycloak (KCB-004, PRD §5/§12 PO-2).
 * Centralise l'extraction des claims pour que tous les modules partagent la meme convention :
 * {@code sub} = identifiant ASPEN de reference (acteur), {@code azp} (repli {@code client_id}) =
 * service appelant, {@code account_status} = statut du compte (noms parametrables via {@code
 * security.decision.*}, OPEN-SEC-07), {@code email}, {@code preferred_username} et {@code
 * realm_access.roles} pour les roles techniques realm (jamais les permissions metier ASPEN).
 */
@Component
public class JwtClaimMapping {

  /** Claim OIDC standard portant l'identifiant unique du sujet (= actorId ASPEN, PO-2). */
  public static final String SUBJECT_CLAIM = "sub";

  /** Claim OIDC standard portant l'adresse e-mail de l'utilisateur. */
  public static final String EMAIL_CLAIM = "email";

  /** Claim OIDC standard portant le nom d'utilisateur du realm. */
  public static final String USERNAME_CLAIM = "preferred_username";

  /** Claim Keycloak portant le contexte d'acces realm ({@code roles} = roles techniques). */
  public static final String REALM_ACCESS_CLAIM = "realm_access";

  /** Cle interne du claim {@code realm_access} listant les roles techniques du realm. */
  public static final String REALM_ROLES_CLAIM = "roles";

  /** Repli standard du claim portant l'identifiant du client appelant. */
  public static final String CLIENT_ID_CLAIM = "client_id";

  private final DecisionProperties decisionProperties;

  public JwtClaimMapping(DecisionProperties decisionProperties) {
    this.decisionProperties = decisionProperties;
  }

  /** Identifiant ASPEN de reference de l'acteur ({@code sub}, PO-2). */
  public String subject(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }

  /** Service appelant : claim configure ({@code azp} par defaut), repli {@code client_id}. */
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

  /** Statut du compte ASPEN tel que transmis par claim ({@code account_status}, OPEN-SEC-03). */
  public String accountStatus(Jwt jwt) {
    return jwt == null ? null : jwt.getClaimAsString(decisionProperties.accountStatusClaim());
  }

  /** Adresse e-mail ({@code email}). */
  public String email(Jwt jwt) {
    return jwt == null ? null : jwt.getClaimAsString(EMAIL_CLAIM);
  }

  /** Nom d'utilisateur du realm ({@code preferred_username}). */
  public String username(Jwt jwt) {
    return jwt == null ? null : jwt.getClaimAsString(USERNAME_CLAIM);
  }

  /** Roles techniques du realm ({@code realm_access.roles}) — jamais des permissions metier. */
  public List<String> realmRoles(Jwt jwt) {
    if (jwt == null) {
      return List.of();
    }
    Object realmAccess = jwt.getClaim(REALM_ACCESS_CLAIM);
    if (realmAccess instanceof Map<?, ?> map
        && map.get(REALM_ROLES_CLAIM) instanceof List<?> roles) {
      return roles.stream().filter(String.class::isInstance).map(String.class::cast).toList();
    }
    return List.of();
  }
}
