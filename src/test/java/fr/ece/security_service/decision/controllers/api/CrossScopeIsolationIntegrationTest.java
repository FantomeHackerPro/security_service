package fr.ece.security_service.decision.controllers.api;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.enums.ScopeType;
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
import org.springframework.test.web.servlet.ResultActions;

/**
 * Tests de non-regression de l'isolation des portees (SEC-F-011, SEC-F-012, AT-SEC-016, DoD §23 ;
 * `DEC-S7-03`) : un droit accorde dans une portee ne doit jamais fuiter vers une autre portee de
 * meme type ni vers un autre niveau de portee (acces croises refuses).
 */
@AutoConfigureMockMvc
class CrossScopeIsolationIntegrationTest extends AbstractIntegrationTest {

  private static final String EVALUATE = "security.decision.evaluate";

  @Autowired private MockMvc mockMvc;
  @Autowired private RoleService roleService;
  @Autowired private SubjectRoleAssignmentRepository assignmentRepository;

  @Test
  void organizationGrantDoesNotLeakToAnotherOrganization() throws Exception {
    RoleResponse role = newRole("project.read");
    String actor = "user-" + UUID.randomUUID();
    saveAssignment(actor, role.id(), ScopeType.ORGANIZATION, "org-A", AssignmentState.ACTIVE);

    evaluate(actor, "project.read", ScopeType.ORGANIZATION, "org-A")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("ALLOW"));

    evaluate(actor, "project.read", ScopeType.ORGANIZATION, "org-B")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("MISSING_PERMISSION"));
  }

  @Test
  void projectGrantDoesNotLeakToAnotherProject() throws Exception {
    RoleResponse role = newRole("project.read");
    String actor = "user-" + UUID.randomUUID();
    saveAssignment(actor, role.id(), ScopeType.PROJECT, "proj-1", AssignmentState.ACTIVE);

    evaluate(actor, "project.read", ScopeType.PROJECT, "proj-1")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("ALLOW"));

    evaluate(actor, "project.read", ScopeType.PROJECT, "proj-2")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"));
  }

  @Test
  void organizationGrantDoesNotLeakToProjectScope() throws Exception {
    RoleResponse role = newRole("project.read");
    String actor = "user-" + UUID.randomUUID();
    saveAssignment(actor, role.id(), ScopeType.ORGANIZATION, "org-A", AssignmentState.ACTIVE);

    evaluate(actor, "project.read", ScopeType.PROJECT, "org-A")
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("MISSING_PERMISSION"));
  }

  @Test
  void projectGrantDoesNotLeakToPlatformScope() throws Exception {
    RoleResponse role = newRole("project.read");
    String actor = "user-" + UUID.randomUUID();
    saveAssignment(actor, role.id(), ScopeType.PROJECT, "proj-1", AssignmentState.ACTIVE);

    evaluate(actor, "project.read", ScopeType.PLATFORM, null)
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.decision").value("DENY"))
        .andExpect(jsonPath("$.reasonCode").value("MISSING_PERMISSION"));
  }

  private ResultActions evaluate(String actor, String action, ScopeType scopeType, String scopeId)
      throws Exception {
    String scopeIdJson = scopeId == null ? "null" : "\"" + scopeId + "\"";
    return mockMvc.perform(
        post("/api/v1/authorization/decisions")
            .with(jwt().authorities(new SimpleGrantedAuthority(EVALUATE)))
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"actorId\":\"%s\",\"action\":\"%s\",\"scopeType\":\"%s\",\"scopeId\":%s}"
                    .formatted(actor, action, scopeType, scopeIdJson)));
  }

  /** Cree un role ASPEN portant les permissions demandees (catalogue seede, S2). */
  private RoleResponse newRole(String... permissionCodes) {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);
    RoleResponse role =
        roleService.create(new RoleCreateRequest(code, "Role " + code, null), "setup");
    for (String permissionCode : permissionCodes) {
      roleService.grantPermission(role.id(), permissionCode, "setup");
    }
    return role;
  }

  private void saveAssignment(
      String subjectId, UUID roleId, ScopeType scopeType, String scopeId, AssignmentState state) {
    Instant now = Instant.now();
    assignmentRepository.save(
        SubjectRoleAssignment.builder()
            .id(UUID.randomUUID())
            .subjectId(subjectId)
            .roleId(roleId)
            .scopeType(scopeType)
            .scopeId(scopeId)
            .state(state)
            .grantedBy("setup")
            .grantedAt(now)
            .createdAt(now)
            .updatedAt(now)
            .build());
  }
}
