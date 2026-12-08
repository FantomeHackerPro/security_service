package fr.ece.security_service.audit.controllers.api;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Tests d'integration du module audit (AT-SEC-011/012) : persistance reelle (Testcontainers),
 * exposition controlee et expurgation des etats.
 */
@AutoConfigureMockMvc
class AuditIntegrationTest extends AbstractIntegrationTest {

  private static final String READ = "security.audit.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;

  @Test
  void recordsAndExposesChangesAndDecisions() throws Exception {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            ChangeType.CREATION,
            AuditTargetType.ROLE,
            "role-1",
            ScopeType.ORGANIZATION,
            "org-1",
            "actor-1",
            "identity-service",
            Map.of("code", "ROLE_A"),
            Map.of("code", "ROLE_B", "accessToken", "leaked"),
            "corr-1"));
    auditService.recordDecision(
        new AuthorizationDecisionAuditCommand(
            "dec-1",
            "actor-1",
            "project-management-service",
            "project.read",
            "project",
            "p-1",
            ScopeType.PROJECT,
            "p-1",
            Decision.ALLOW,
            "PERMISSION_GRANTED",
            null,
            "corr-2"));

    mockMvc
        .perform(
            get("/api/v1/audit/changes").with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalElements", greaterThanOrEqualTo(1)))
        .andExpect(jsonPath("$.content[0].targetId").value("role-1"))
        .andExpect(jsonPath("$.content[0].actorId").value("actor-1"))
        .andExpect(jsonPath("$.content[0].correlationId").value("corr-1"))
        .andExpect(jsonPath("$.content[0].afterState", not(containsString("leaked"))));

    mockMvc
        .perform(
            get("/api/v1/audit/decisions")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.content[0].decision").value("ALLOW"))
        .andExpect(jsonPath("$.content[0].reasonCode").value("PERMISSION_GRANTED"))
        .andExpect(jsonPath("$.content[0].correlationId").value("corr-2"));
  }

  @Test
  void changesEndpointRequiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/audit/changes")).andExpect(status().isUnauthorized());
  }

  @Test
  void changesEndpointRequiresAuditAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/audit/changes").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void rejectsOutOfRangePageSize() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/audit/changes")
                .param("size", "1000")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }
}
