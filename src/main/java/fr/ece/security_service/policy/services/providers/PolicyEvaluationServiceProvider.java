package fr.ece.security_service.policy.services.providers;

import fr.ece.security_service.configs.InvalidRequestException;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.dtos.response.PolicyEvaluationResponse;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.repository.AuthorizationPolicyRepository;
import fr.ece.security_service.policy.services.PolicyEvaluationService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Moteur d'evaluation des politiques (SEC-F-008 ; DEC-S8-01/02/03/04). Lecture seule, bornee (R9).
 * Deterministe : les politiques applicables sont ordonnees par specificite decroissante ({@code
 * PROJECT} &gt; {@code ORGANIZATION} &gt; {@code PLATFORM}), puis {@code priority} decroissante,
 * puis {@code code} croissant (DEC-S8-03). Le resultat obeit a <b>deny-overrides</b> : un {@code
 * DENY} correspondant l'emporte ; un {@code ALLOW} correspondant n'accorde rien (DEC-S8-02).
 *
 * <p>Une definition nulle/vide rend la politique inerte ; une definition stockee illisible (ligne
 * anterieure au branchement S8) est traitee comme non correspondante et journalisee, afin de ne
 * jamais interrompre une decision (fail-closed : elle n'accorde aucun droit).
 */
@Service
public class PolicyEvaluationServiceProvider implements PolicyEvaluationService {

  private static final Logger LOG = LoggerFactory.getLogger(PolicyEvaluationServiceProvider.class);

  private static final int MAX_VERSION_LENGTH = 32;
  private static final String HASH_ALGORITHM = "SHA-256";

  private static final Comparator<AuthorizationPolicy> APPLICATION_ORDER =
      Comparator.comparingInt((AuthorizationPolicy policy) -> specificity(policy.getScopeType()))
          .reversed()
          .thenComparing(Comparator.comparingInt(AuthorizationPolicy::getPriority).reversed())
          .thenComparing(AuthorizationPolicy::getCode);

  private final AuthorizationPolicyRepository repository;
  private final PolicyDefinitionParser parser;

  public PolicyEvaluationServiceProvider(
      AuthorizationPolicyRepository repository, PolicyDefinitionParser parser) {
    this.repository = repository;
    this.parser = parser;
  }

  @Override
  @Transactional(readOnly = true)
  public PolicyEvaluationResponse evaluate(
      String action, ScopeType scopeType, String scopeId, Map<String, String> context) {
    Objects.requireNonNull(action, "action");
    ScopeType scope = scopeType == null ? ScopeType.PLATFORM : scopeType;
    Map<String, String> ctx = context == null ? Map.of() : context;

    List<AuthorizationPolicy> applicable =
        repository.findApplicable(PolicyState.ACTIVE, ScopeType.PLATFORM, scope, scopeId);

    List<AuthorizationPolicy> matching = new ArrayList<>();
    boolean denied = false;
    for (AuthorizationPolicy policy : applicable.stream().sorted(APPLICATION_ORDER).toList()) {
      PolicyRule rule = ruleOf(policy);
      if (rule == null || !rule.matchesAction(action) || !conditionsSatisfied(rule, ctx)) {
        continue;
      }
      matching.add(policy);
      if (rule.effect() == PolicyRule.Effect.DENY) {
        denied = true;
      }
    }
    return new PolicyEvaluationResponse(denied, versionOf(matching));
  }

  private PolicyRule ruleOf(AuthorizationPolicy policy) {
    try {
      return parser.parse(policy.getDefinition());
    } catch (InvalidRequestException unreadable) {
      LOG.warn(
          "Politique {} ignoree : definition stockee illisible ({})",
          policy.getCode(),
          unreadable.getMessage());
      return null;
    }
  }

  private static boolean conditionsSatisfied(PolicyRule rule, Map<String, String> context) {
    for (PolicyRule.PolicyCondition condition : rule.conditions()) {
      String actual = context.get(condition.key());
      if (actual == null || !matchesCondition(condition, actual)) {
        return false;
      }
    }
    return true;
  }

  private static boolean matchesCondition(PolicyRule.PolicyCondition condition, String actual) {
    List<String> values = condition.values();
    return switch (condition.operator()) {
      case EQUALS -> values.get(0).equals(actual);
      case NOT_EQUALS -> !values.get(0).equals(actual);
      case IN -> values.contains(actual);
      case NOT_IN -> !values.contains(actual);
    };
  }

  /**
   * Empreinte deterministe des politiques correspondantes (DEC-S8-04) : {@code code@version} dans
   * l'ordre d'application si la concatenation tient en {@value #MAX_VERSION_LENGTH} caracteres,
   * sinon SHA-256 tronque. Aucune correspondance -&gt; {@code null}.
   */
  private static String versionOf(List<AuthorizationPolicy> matching) {
    if (matching.isEmpty()) {
      return null;
    }
    String joined =
        matching.stream()
            .map(
                policy ->
                    policy.getCode()
                        + "@"
                        + (policy.getVersion() == null ? 0L : policy.getVersion()))
            .collect(Collectors.joining(","));
    if (joined.length() <= MAX_VERSION_LENGTH) {
      return joined;
    }
    return sha256Hex(joined).substring(0, MAX_VERSION_LENGTH);
  }

  private static String sha256Hex(String value) {
    try {
      MessageDigest digest = MessageDigest.getInstance(HASH_ALGORITHM);
      return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException unavailable) {
      throw new IllegalStateException(HASH_ALGORITHM + " indisponible", unavailable);
    }
  }

  private static int specificity(ScopeType scopeType) {
    if (scopeType == null) {
      return 0;
    }
    return switch (scopeType) {
      case PROJECT -> 3;
      case ORGANIZATION -> 2;
      case PLATFORM -> 1;
    };
  }
}
