package fr.ece.security_service.audit.controllers.api;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItems;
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
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Tests d'integration de la federation des signaux: flux unifie expose sous l'autorite {@code
 * security.audit.read} a partir des signaux existants (persistance reelle Testcontainers).
 */
@AutoConfigureMockMvc
class SecuritySignalIntegrationTest extends AbstractIntegrationTest {

  private static final String READ = "security.audit.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;

  @Test
  void federatesExistingSignalsForAuditReader() throws Exception {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            ChangeType.REVOCATION,
            AuditTargetType.ASSIGNMENT,
            "assign-signal",
            ScopeType.PROJECT,
            "p-signal",
            "actor-signal",
            "project-management-service",
            null,
            null,
            "corr-signal-1"));
    auditService.recordDecision(
        new AuthorizationDecisionAuditCommand(
            "dec-signal",
            "actor-signal",
            "project-management-service",
            "project.read",
            "project",
            "p-signal",
            ScopeType.PROJECT,
            "p-signal",
            Decision.DENY,
            "MISSING_PERMISSION",
            null,
            "corr-signal-2"));

    mockMvc
        .perform(
            get("/api/v1/security/signals")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalElements", greaterThanOrEqualTo(2)))
        .andExpect(
            jsonPath(
                "$.content[*].signalType", hasItems("ACCESS_CHANGE", "AUTHORIZATION_DECISION")));
  }

  @Test
  void requiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/security/signals")).andExpect(status().isUnauthorized());
  }

  @Test
  void requiresAuditAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/security/signals").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void rejectsOutOfRangePageSize() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/security/signals")
                .param("size", "1000")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }
}
