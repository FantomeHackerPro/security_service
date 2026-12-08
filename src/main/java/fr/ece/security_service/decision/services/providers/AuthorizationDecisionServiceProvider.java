package fr.ece.security_service.decision.services.providers;

import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.configs.CorrelationIdFilter;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.decision.dtos.request.AuthorizationDecisionRequest;
import fr.ece.security_service.decision.dtos.response.AuthorizationDecisionResponse;
import fr.ece.security_service.decision.services.AuthorizationDecisionService;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.DecisionReasonCode;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.integration.identity.AccountStatusUnavailableException;
import fr.ece.security_service.integration.identity.AccountStatusVerifier;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.PermissionCriticality;
import fr.ece.security_service.permission.services.PermissionService;
import fr.ece.security_service.policy.dtos.response.PolicyEvaluationResponse;
import fr.ece.security_service.policy.services.PolicyEvaluationService;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * Implementation du module de decision (SEC-F-006, SEC-F-007, SEC-F-008, SEC-F-017, SEC-F-021,
 * SEC-F-022). Deterministe et fail-closed : toute incertitude (portee incoherente, action inconnue,
 * compte non confirmable, dependance indisponible) produit {@code DENY}, jamais {@code ALLOW}.
 * Aucune transaction ne couvre l'appel reseau au controle du statut (R7) ; chaque decision est
 * journalisee (SEC-F-015, R33). Les droits effectifs sont resolus via {@code AssignmentService} et
 * les actions via {@code PermissionService} (R5). Les decisions sont instrumentees (SEC-NF-002/006,
 * R40, `DEC-S7-01`) : latence, issue (ALLOW/DENY) et erreurs techniques.
 */
@Service
public class AuthorizationDecisionServiceProvider implements AuthorizationDecisionService {

  /** Valeurs de claim considerees comme « compte actif » ; toute autre valeur non vide refuse. */
  private static final Set<String> ACTIVE_CLAIM_VALUES = Set.of("ACTIVE", "ENABLED", "TRUE");

  private static final String METRIC_DECISIONS = "security.decisions";
  private static final String METRIC_LATENCY = "security.decision.latency";
  private static final String METRIC_ERRORS = "security.decision.errors";
  private static final String TAG_DECISION = "decision";
  private static final String TAG_REASON = "reason";
  private static final String TAG_CAUSE = "cause";

  private final AssignmentService assignmentService;
  private final PermissionService permissionService;
  private final AuditService auditService;
  private final AccountStatusVerifier accountStatusVerifier;
  private final PolicyEvaluationService policyEvaluationService;
  private final Clock clock;
  private final MeterRegistry meterRegistry;

  public AuthorizationDecisionServiceProvider(
      AssignmentService assignmentService,
      PermissionService permissionService,
      AuditService auditService,
      AccountStatusVerifier accountStatusVerifier,
      PolicyEvaluationService policyEvaluationService,
      Clock clock,
      MeterRegistry meterRegistry) {
    this.assignmentService = assignmentService;
    this.permissionService = permissionService;
    this.auditService = auditService;
    this.accountStatusVerifier = accountStatusVerifier;
    this.policyEvaluationService = policyEvaluationService;
    this.clock = clock;
    this.meterRegistry = meterRegistry;
  }

  @Override
  public AuthorizationDecisionResponse evaluate(
      AuthorizationDecisionRequest request, String clientService, String accountStatus) {
    Timer.Sample sample = Timer.start(meterRegistry);
    try {
      return decide(sample, request, clientService, accountStatus);
    } catch (RuntimeException unexpected) {
      meterRegistry
          .counter(METRIC_ERRORS, TAG_CAUSE, unexpected.getClass().getSimpleName())
          .increment();
      throw unexpected;
    }
  }

  private AuthorizationDecisionResponse decide(
      Timer.Sample sample,
      AuthorizationDecisionRequest request,
      String clientService,
      String accountStatus) {
    ScopeType scopeType = request.scopeType() == null ? ScopeType.PLATFORM : request.scopeType();
    String scopeId = normalizeScopeId(request.scopeId());
    boolean scopeCoherent = scopeType == ScopeType.PLATFORM ? scopeId == null : scopeId != null;
    if (!scopeCoherent) {
      return record(
          sample,
          request,
          scopeType,
          scopeId,
          clientService,
          DecisionReasonCode.INCOHERENT_SCOPE,
          null);
    }

    PermissionResponse permission;
    try {
      permission = permissionService.findByCode(request.action());
    } catch (ResourceNotFoundException unknownAction) {
      return record(
          sample,
          request,
          scopeType,
          scopeId,
          clientService,
          DecisionReasonCode.UNKNOWN_ACTION,
          null);
    }

    if (accountInactive(accountStatus)) {
      return record(
          sample,
          request,
          scopeType,
          scopeId,
          clientService,
          DecisionReasonCode.ACCOUNT_INACTIVE,
          null);
    }
    if (isSensitive(permission.criticality())) {
      try {
        if (!accountStatusVerifier.isActive(request.actorId())) {
          return record(
              sample,
              request,
              scopeType,
              scopeId,
              clientService,
              DecisionReasonCode.ACCOUNT_INACTIVE,
              null);
        }
      } catch (AccountStatusUnavailableException unavailable) {
        return record(
            sample,
            request,
            scopeType,
            scopeId,
            clientService,
            DecisionReasonCode.ACCOUNT_STATUS_UNAVAILABLE,
            null);
      }
    }

    SubjectEffectiveRightsResponse rights =
        assignmentService.effectiveRights(request.actorId(), scopeType, scopeId);
    boolean rbacAllowed =
        rights.permissionCodes() != null && rights.permissionCodes().contains(request.action());

    // Politiques : restriction seule / deny-overrides (DEC-S8-02). Le RBAC reste la condition
    // necessaire ; une politique correspondante ne peut que refuser un droit deja accorde.
    PolicyEvaluationResponse policy =
        policyEvaluationService.evaluate(request.action(), scopeType, scopeId, request.context());
    if (rbacAllowed && policy.denied()) {
      return record(
          sample,
          request,
          scopeType,
          scopeId,
          clientService,
          DecisionReasonCode.POLICY_DENIED,
          policy.policyVersion());
    }
    return record(
        sample,
        request,
        scopeType,
        scopeId,
        clientService,
        rbacAllowed ? DecisionReasonCode.ALLOWED : DecisionReasonCode.MISSING_PERMISSION,
        policy.policyVersion());
  }

  private AuthorizationDecisionResponse record(
      Timer.Sample sample,
      AuthorizationDecisionRequest request,
      ScopeType scopeType,
      String scopeId,
      String clientService,
      DecisionReasonCode reasonCode,
      String policyVersion) {
    Decision decision = reasonCode == DecisionReasonCode.ALLOWED ? Decision.ALLOW : Decision.DENY;
    String decisionId = UUID.randomUUID().toString();
    Instant evaluatedAt = clock.instant();
    String correlationId = MDC.get(CorrelationIdFilter.MDC_KEY);
    auditService.recordDecision(
        new AuthorizationDecisionAuditCommand(
            decisionId,
            request.actorId(),
            clientService,
            request.action(),
            request.resourceType(),
            request.resourceId(),
            scopeType,
            scopeId,
            decision,
            reasonCode.name(),
            policyVersion,
            correlationId));
    meterRegistry
        .counter(METRIC_DECISIONS, TAG_DECISION, decision.name(), TAG_REASON, reasonCode.name())
        .increment();
    sample.stop(
        Timer.builder(METRIC_LATENCY).tag(TAG_DECISION, decision.name()).register(meterRegistry));
    return new AuthorizationDecisionResponse(
        decision, decisionId, reasonCode.name(), policyVersion, evaluatedAt, correlationId);
  }

  private static boolean isSensitive(PermissionCriticality criticality) {
    return criticality == PermissionCriticality.HIGH
        || criticality == PermissionCriticality.CRITICAL;
  }

  private static boolean accountInactive(String accountStatus) {
    if (!StringUtils.hasText(accountStatus)) {
      return false;
    }
    return !ACTIVE_CLAIM_VALUES.contains(accountStatus.trim().toUpperCase(Locale.ROOT));
  }

  private static String normalizeScopeId(String scopeId) {
    return StringUtils.hasText(scopeId) ? scopeId.trim() : null;
  }
}
