package fr.ece.security_service.indicator.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.DecisionCounts;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.PolicyStateCounts;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.StateCounts;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.services.PermissionService;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.services.PolicyService;
import fr.ece.security_service.role.entities.RoleState;
import fr.ece.security_service.role.services.RoleService;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * Tests du provider d'indicateurs: agregation des comptages via les interfaces {@code Service} de
 * chaque module, sans acces direct aux repositories.
 */
@ExtendWith(MockitoExtension.class)
class SecurityIndicatorServiceProviderTest {

  @Mock private PermissionService permissionService;
  @Mock private RoleService roleService;
  @Mock private AssignmentService assignmentService;
  @Mock private PolicyService policyService;
  @Mock private AuditService auditService;

  @InjectMocks private SecurityIndicatorServiceProvider provider;

  @Test
  void aggregatesCountsFromEachModuleService() {
    when(permissionService.findAll(0, 1, null, null)).thenReturn(paged(5));
    when(permissionService.findAll(0, 1, null, PermissionState.ACTIVE)).thenReturn(paged(3));
    when(permissionService.findAll(0, 1, null, PermissionState.INACTIVE)).thenReturn(paged(2));
    when(roleService.findAll(0, 1, null)).thenReturn(paged(4));
    when(roleService.findAll(0, 1, RoleState.ACTIVE)).thenReturn(paged(4));
    when(roleService.findAll(0, 1, RoleState.INACTIVE)).thenReturn(paged(0));
    when(assignmentService.findAll(0, 1, null, null, null, null)).thenReturn(paged(7));
    when(assignmentService.findAll(0, 1, null, null, null, AssignmentState.ACTIVE))
        .thenReturn(paged(6));
    when(assignmentService.findAll(0, 1, null, null, null, AssignmentState.INACTIVE))
        .thenReturn(paged(1));
    when(policyService.findAll(0, 1, null)).thenReturn(paged(6));
    when(policyService.findAll(0, 1, PolicyState.DRAFT)).thenReturn(paged(1));
    when(policyService.findAll(0, 1, PolicyState.ACTIVE)).thenReturn(paged(4));
    when(policyService.findAll(0, 1, PolicyState.INACTIVE)).thenReturn(paged(1));
    when(auditService.countDecisions(Decision.ALLOW)).thenReturn(10L);
    when(auditService.countDecisions(Decision.DENY)).thenReturn(4L);

    SecurityIndicatorsResponse result = provider.indicators();

    assertThat(result.permissions()).isEqualTo(new StateCounts(5, 3, 2));
    assertThat(result.roles()).isEqualTo(new StateCounts(4, 4, 0));
    assertThat(result.assignments()).isEqualTo(new StateCounts(7, 6, 1));
    assertThat(result.policies()).isEqualTo(new PolicyStateCounts(6, 1, 4, 1));
    assertThat(result.decisions()).isEqualTo(new DecisionCounts(10, 4));
  }

  @Test
  void returnsZeroCountsWhenNoData() {
    when(permissionService.findAll(0, 1, null, null)).thenReturn(paged(0));
    when(permissionService.findAll(0, 1, null, PermissionState.ACTIVE)).thenReturn(paged(0));
    when(permissionService.findAll(0, 1, null, PermissionState.INACTIVE)).thenReturn(paged(0));
    when(roleService.findAll(0, 1, null)).thenReturn(paged(0));
    when(roleService.findAll(0, 1, RoleState.ACTIVE)).thenReturn(paged(0));
    when(roleService.findAll(0, 1, RoleState.INACTIVE)).thenReturn(paged(0));
    when(assignmentService.findAll(0, 1, null, null, null, null)).thenReturn(paged(0));
    when(assignmentService.findAll(0, 1, null, null, null, AssignmentState.ACTIVE))
        .thenReturn(paged(0));
    when(assignmentService.findAll(0, 1, null, null, null, AssignmentState.INACTIVE))
        .thenReturn(paged(0));
    when(policyService.findAll(0, 1, null)).thenReturn(paged(0));
    when(policyService.findAll(0, 1, PolicyState.DRAFT)).thenReturn(paged(0));
    when(policyService.findAll(0, 1, PolicyState.ACTIVE)).thenReturn(paged(0));
    when(policyService.findAll(0, 1, PolicyState.INACTIVE)).thenReturn(paged(0));
    when(auditService.countDecisions(Decision.ALLOW)).thenReturn(0L);
    when(auditService.countDecisions(Decision.DENY)).thenReturn(0L);

    SecurityIndicatorsResponse result = provider.indicators();

    assertThat(result.permissions()).isEqualTo(new StateCounts(0, 0, 0));
    assertThat(result.policies()).isEqualTo(new PolicyStateCounts(0, 0, 0, 0));
    assertThat(result.decisions()).isEqualTo(new DecisionCounts(0, 0));
  }

  private static <T> PagedResponse<T> paged(long total) {
    return new PagedResponse<>(List.of(), 0, 1, total, (int) total);
  }
}
