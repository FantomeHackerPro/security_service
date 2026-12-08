package fr.ece.security_service.decision.controllers.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.repository.AuthorizationPolicyRepository;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.services.RoleService;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Tests d'integration du module decision (SEC-F-006, SEC-F-007, SEC-F-017, SEC-F-021, SEC-F-022 ;
 * AT-SEC-002/003/004/009/010/012) : persistance et droits reels (Testcontainers), determinisme,
 * fail-closed, portee, autorisation et audit des decisions.
 */
@AutoConfigureMockMvc
class AuthorizationDecisionIntegrationTest extends AbstractIntegrationTest {

  private static final String EVALUATE = "security.decision.evaluate";
  private static final String CLIENT_SERVICE = "project-management-service";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;
  @Autowired private RoleService roleService;
  @Autowired private SubjectRoleAssignmentRepository assignmentRepository;
  @Autowired private AuthorizationPolicyRepository policyRepository;

  @Test
  void allowWhenActorHoldsPermissionInScope() throws Exception {
    String actor = "actor-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "project.read", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("ALLOW"))
        .andExpect(jsonPath("$.reasonCode").value("ALLOWED"));
  }

  @Test
  void denyWhenActorLacksPermission() throws Exception {
    String actor = "actor-" + UUID.randomUUID();

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "project.read", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("MISSING_PERMISSION"));
  }

  @Test
  void denyUnknownAction() throws Exception {
    String actor = "actor-" + UUID.randomUUID();

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "action.inconnue", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("UNKNOWN_ACTION"));
  }

  @Test
  void denyIncoherentScope() throws Exception {
    String actor = "actor-" + UUID.randomUUID();

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "project.read", "PLATFORM", "org-1")))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("INCOHERENT_SCOPE"));
  }

  @Test
  void failClosedForSensitiveActionWithoutIdentity() throws Exception {
    // Action sensible (CRITICAL) : le statut du compte doit etre confirme par Identity. Le contrat
    // etant absent (OPEN-SEC-03/DEC-ALIGN-01), le verificateur est fail-closed : DENY, jamais ALLOW
    // (AT-SEC-010, SEC-NF-003).
    String actor = "actor-" + UUID.randomUUID();
    bootstrapActor(actor, "security.role.manage");

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "security.role.manage", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("ACCOUNT_STATUS_UNAVAILABLE"));
  }

  @Test
  void auditsDecisionWithCorrelationIdAndClientService() throws Exception {
    String actor = "actor-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");

    String payload =
        mockMvc
            .perform(
                post("/api/v1/authorization/decisions")
                    .with(decisionJwt(actor))
                    .header("X-Correlation-Id", "corr-int-1")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body(actor, "project.read", "PLATFORM", null)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.correlationId").value("corr-int-1"))
            .andReturn()
            .getResponse()
            .getContentAsString();
    String decisionId = JsonPath.read(payload, "$.decisionId");

    PagedResponse<AuthorizationDecisionAuditResponse> decisions =
        auditService.findDecisions(0, 200);
    AuthorizationDecisionAuditResponse entry =
        decisions.content().stream()
            .filter(row -> decisionId.equals(row.decisionId()))
            .findFirst()
            .orElseThrow();
    assertThat(entry.decision()).isEqualTo(Decision.ALLOW);
    assertThat(entry.actorId()).isEqualTo(actor);
    assertThat(entry.clientService()).isEqualTo(CLIENT_SERVICE);
    assertThat(entry.correlationId()).isEqualTo("corr-int-1");
    assertThat(entry.action()).isEqualTo("project.read");
  }

  @Test
  void rejectsInvalidBody() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt("actor"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"action\":\"project.read\",\"scopeType\":\"PLATFORM\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void requiresAuthentication() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body("actor", "project.read", "PLATFORM", null)))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void requiresEvaluateAuthority() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(jwt().jwt(builder -> builder.subject("actor")))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body("actor", "project.read", "PLATFORM", null)))
        .andExpect(status().isForbidden());
  }

  @Test
  void denyWhenActivePolicyRestrictsGrantedPermission() throws Exception {
    String actor = "actor-" + UUID.randomUUID();
    bootstrapActor(actor, "project.update");
    saveActivePolicy("{\"schemaVersion\":1,\"effect\":\"DENY\",\"actions\":[\"project.update\"]}");

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "project.update", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("POLICY_DENIED"))
        .andExpect(jsonPath("$.policyVersion").isNotEmpty());
  }

  @Test
  void activeAllowPolicyCannotGrantMissingPermission() throws Exception {
    String actor = "actor-" + UUID.randomUUID();
    saveActivePolicy(
        "{\"schemaVersion\":1,\"effect\":\"ALLOW\",\"actions\":[\"project.archive\"]}");

    mockMvc
        .perform(
            post("/api/v1/authorization/decisions")
                .with(decisionJwt(actor))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(actor, "project.archive", "PLATFORM", null)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("MISSING_PERMISSION"));
  }

  private void saveActivePolicy(String definition) {
    Instant now = Instant.now();
    policyRepository.save(
        AuthorizationPolicy.builder()
            .id(UUID.randomUUID())
            .code("POL_" + UUID.randomUUID().toString().substring(0, 8))
            .name("Politique test")
            .definition(definition)
            .priority(0)
            .scopeType(ScopeType.PLATFORM)
            .scopeId(null)
            .state(PolicyState.ACTIVE)
            .createdAt(now)
            .updatedAt(now)
            .build());
  }

  private static RequestPostProcessor decisionJwt(String actor) {
    return jwt()
        .jwt(
            builder ->
                builder
                    .subject(actor)
                    .claim("azp", CLIENT_SERVICE)
                    .claim("account_status", "ACTIVE"))
        .authorities(new SimpleGrantedAuthority(EVALUATE));
  }

  private static String body(String actor, String action, String scopeType, String scopeId) {
    String scopeIdJson = scopeId == null ? "" : ",\"scopeId\":\"" + scopeId + "\"";
    return "{\"actorId\":\"%s\",\"action\":\"%s\",\"resourceType\":\"project\",\"resourceId\":\"project-456\",\"scopeType\":\"%s\"%s}"
        .formatted(actor, action, scopeType, scopeIdJson);
  }

  private RoleResponse newRole(String... permissionCodes) {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);
    RoleResponse role =
        roleService.create(new RoleCreateRequest(code, "Role " + code, null), "setup");
    for (String permissionCode : permissionCodes) {
      roleService.grantPermission(role.id(), permissionCode, "setup");
    }
    return role;
  }

  private void bootstrapActor(String actorId, String... permissionCodes) {
    RoleResponse role = newRole(permissionCodes);
    Instant now = Instant.now();
    assignmentRepository.save(
        SubjectRoleAssignment.builder()
            .id(UUID.randomUUID())
            .subjectId(actorId)
            .roleId(role.id())
            .scopeType(ScopeType.PLATFORM)
            .scopeId(null)
            .state(AssignmentState.ACTIVE)
            .grantedBy("setup")
            .grantedAt(now)
            .createdAt(now)
            .updatedAt(now)
            .build());
  }
}
