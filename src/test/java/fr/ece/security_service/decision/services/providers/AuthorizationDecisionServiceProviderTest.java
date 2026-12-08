package fr.ece.security_service.decision.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.configs.CorrelationIdFilter;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.decision.dtos.request.AuthorizationDecisionRequest;
import fr.ece.security_service.decision.dtos.response.AuthorizationDecisionResponse;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.integration.identity.AccountStatusUnavailableException;
import fr.ece.security_service.integration.identity.AccountStatusVerifier;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.PermissionCriticality;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.services.PermissionService;
import fr.ece.security_service.policy.dtos.response.PolicyEvaluationResponse;
import fr.ece.security_service.policy.services.PolicyEvaluationService;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.MDC;

/**
 * Tests unitaires du module de decision (SEC-F-006, SEC-F-007, SEC-F-017, SEC-F-021) :
 * determinisme, fail-closed, coherence de portee et tracabilite. Dependances mockees (R5).
 */
@ExtendWith(MockitoExtension.class)
class AuthorizationDecisionServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:15:30Z");
  private static final String ACTOR = "user-1";
  private static final String CORRELATION = "corr-test-1";

  @Mock private AssignmentService assignmentService;
  @Mock private PermissionService permissionService;
  @Mock private AuditService auditService;
  @Mock private AccountStatusVerifier accountStatusVerifier;
  @Mock private PolicyEvaluationService policyEvaluationService;

  private final MeterRegistry meterRegistry = new SimpleMeterRegistry();

  private AuthorizationDecisionServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new AuthorizationDecisionServiceProvider(
            assignmentService,
            permissionService,
            auditService,
            accountStatusVerifier,
            policyEvaluationService,
            Clock.fixed(NOW, ZoneOffset.UTC),
            meterRegistry);
    lenient()
        .when(policyEvaluationService.evaluate(any(), any(), any(), any()))
        .thenReturn(new PolicyEvaluationResponse(false, null));
    MDC.put(CorrelationIdFilter.MDC_KEY, CORRELATION);
  }

  @AfterEach
  void tearDown() {
    MDC.remove(CorrelationIdFilter.MDC_KEY);
  }

  @Test
  void allowWhenActorHoldsPermissionInScope() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.ALLOW);
    assertThat(response.reasonCode()).isEqualTo("ALLOWED");
    assertThat(response.correlationId()).isEqualTo(CORRELATION);
    assertThat(response.evaluatedAt()).isEqualTo(NOW);

    AuthorizationDecisionAuditCommand audit = captureAudit();
    assertThat(audit.decision()).isEqualTo(Decision.ALLOW);
    assertThat(audit.actorId()).isEqualTo(ACTOR);
    assertThat(audit.clientService()).isEqualTo("pm-service");
    assertThat(audit.action()).isEqualTo("project.read");
    assertThat(audit.correlationId()).isEqualTo(CORRELATION);
  }

  @Test
  void denyWhenActorLacksPermission() {
    when(permissionService.findByCode("project.delete"))
        .thenReturn(permission("project.delete", PermissionCriticality.HIGH));
    when(accountStatusVerifier.isActive(ACTOR)).thenReturn(true);
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.delete", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("MISSING_PERMISSION");
  }

  @Test
  void denyUnknownActionWithoutResolvingRights() {
    when(permissionService.findByCode("unknown.action"))
        .thenThrow(new ResourceNotFoundException("Permission inconnue"));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("unknown.action", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("UNKNOWN_ACTION");
    verify(assignmentService, never()).effectiveRights(any(), any(), any());
  }

  @Test
  void denyPlatformWithScopeId() {
    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.PLATFORM, "org-1"), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("INCOHERENT_SCOPE");
    verify(permissionService, never()).findByCode(any());
  }

  @Test
  void denyNonPlatformWithoutScopeId() {
    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.ORGANIZATION, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("INCOHERENT_SCOPE");
  }

  @Test
  void denyWhenAccountClaimInactive() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.PLATFORM, null), "pm-service", "INACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("ACCOUNT_INACTIVE");
    verify(assignmentService, never()).effectiveRights(any(), any(), any());
  }

  @Test
  void denySensitiveActionWhenIdentityUnavailable() {
    when(permissionService.findByCode("security.role.manage"))
        .thenReturn(permission("security.role.manage", PermissionCriticality.CRITICAL));
    when(accountStatusVerifier.isActive(ACTOR))
        .thenThrow(new AccountStatusUnavailableException("indisponible"));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("security.role.manage", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("ACCOUNT_STATUS_UNAVAILABLE");
    verify(assignmentService, never()).effectiveRights(any(), any(), any());
  }

  @Test
  void allowSensitiveActionWhenIdentityConfirmsActive() {
    when(permissionService.findByCode("project.delete"))
        .thenReturn(permission("project.delete", PermissionCriticality.HIGH));
    when(accountStatusVerifier.isActive(ACTOR)).thenReturn(true);
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.delete")));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.delete", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.ALLOW);
  }

  @Test
  void denySensitiveActionWhenIdentityConfirmsInactive() {
    when(permissionService.findByCode("project.delete"))
        .thenReturn(permission("project.delete", PermissionCriticality.HIGH));
    when(accountStatusVerifier.isActive(ACTOR)).thenReturn(false);

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.delete", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("ACCOUNT_INACTIVE");
  }

  @Test
  void absentScopeDefaultsToPlatform() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));

    provider.evaluate(
        new AuthorizationDecisionRequest(ACTOR, "project.read", null, null, null, null, null),
        null,
        null);

    verify(assignmentService).effectiveRights(ACTOR, ScopeType.PLATFORM, null);
  }

  @Test
  void recordsAllowDecisionAndLatencyMetrics() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));

    provider.evaluate(request("project.read", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(
            meterRegistry
                .find("security.decisions")
                .tag("decision", "ALLOW")
                .tag("reason", "ALLOWED")
                .counter()
                .count())
        .isEqualTo(1.0d);
    assertThat(
            meterRegistry
                .find("security.decision.latency")
                .tag("decision", "ALLOW")
                .timer()
                .count())
        .isEqualTo(1L);
  }

  @Test
  void recordsDenyDecisionMetric() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of()));

    provider.evaluate(request("project.read", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(
            meterRegistry
                .find("security.decisions")
                .tag("decision", "DENY")
                .tag("reason", "MISSING_PERMISSION")
                .counter()
                .count())
        .isEqualTo(1.0d);
  }

  @Test
  void denyWhenMatchingPolicyRestrictsGrantedPermission() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));
    when(policyEvaluationService.evaluate(
            eq("project.read"), eq(ScopeType.PLATFORM), isNull(), any()))
        .thenReturn(new PolicyEvaluationResponse(true, "POL_X@0"));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.DENY);
    assertThat(response.reasonCode()).isEqualTo("POLICY_DENIED");
    assertThat(response.policyVersion()).isEqualTo("POL_X@0");

    AuthorizationDecisionAuditCommand audit = captureAudit();
    assertThat(audit.decision()).isEqualTo(Decision.DENY);
    assertThat(audit.reasonCode()).isEqualTo("POLICY_DENIED");
    assertThat(audit.policyVersion()).isEqualTo("POL_X@0");
  }

  @Test
  void allowExposesPolicyVersionOfMatchingNonRestrictivePolicy() {
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission("project.read", PermissionCriticality.LOW));
    when(assignmentService.effectiveRights(ACTOR, ScopeType.PLATFORM, null))
        .thenReturn(rights(ScopeType.PLATFORM, null, List.of("project.read")));
    when(policyEvaluationService.evaluate(
            eq("project.read"), eq(ScopeType.PLATFORM), isNull(), any()))
        .thenReturn(new PolicyEvaluationResponse(false, "POL_Y@3"));

    AuthorizationDecisionResponse response =
        provider.evaluate(
            request("project.read", ScopeType.PLATFORM, null), "pm-service", "ACTIVE");

    assertThat(response.decision()).isEqualTo(Decision.ALLOW);
    assertThat(response.reasonCode()).isEqualTo("ALLOWED");
    assertThat(response.policyVersion()).isEqualTo("POL_Y@3");
  }

  private AuthorizationDecisionAuditCommand captureAudit() {
    ArgumentCaptor<AuthorizationDecisionAuditCommand> captor =
        ArgumentCaptor.forClass(AuthorizationDecisionAuditCommand.class);
    verify(auditService).recordDecision(captor.capture());
    return captor.getValue();
  }

  private static AuthorizationDecisionRequest request(
      String action, ScopeType scopeType, String scopeId) {
    return new AuthorizationDecisionRequest(
        ACTOR, action, "project", "project-456", scopeType, scopeId, Map.of("k", "v"));
  }

  private static SubjectEffectiveRightsResponse rights(
      ScopeType scopeType, String scopeId, List<String> permissionCodes) {
    return new SubjectEffectiveRightsResponse(
        ACTOR, scopeType, scopeId, List.of("ROLE_TEST"), permissionCodes);
  }

  private static PermissionResponse permission(String code, PermissionCriticality criticality) {
    return new PermissionResponse(
        UUID.randomUUID(),
        code,
        "project",
        "read",
        "project",
        "Description",
        criticality,
        false,
        PermissionState.ACTIVE,
        0L,
        NOW,
        NOW);
  }
}
