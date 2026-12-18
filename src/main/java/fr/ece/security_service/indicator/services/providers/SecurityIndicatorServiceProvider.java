package fr.ece.security_service.indicator.services.providers;

import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.DecisionCounts;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.PolicyStateCounts;
import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse.StateCounts;
import fr.ece.security_service.indicator.services.SecurityIndicatorService;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.services.PermissionService;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.services.PolicyService;
import fr.ece.security_service.role.entities.RoleState;
import fr.ece.security_service.role.services.RoleService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Agrege la posture de securite en lecture seule. N'accede jamais directement aux repositories des
 * autres modules: chaque volume est obtenu via l'interface {@code Service} de son module (regle
 * R5). Les comptages reutilisent la pagination bornee existante (une page de taille 1) sans charger
 * ni exposer les lignes.
 */
@Service
public class SecurityIndicatorServiceProvider implements SecurityIndicatorService {

  private static final int COUNT_PAGE_SIZE = 1;

  private final PermissionService permissionService;
  private final RoleService roleService;
  private final AssignmentService assignmentService;
  private final PolicyService policyService;
  private final AuditService auditService;

  public SecurityIndicatorServiceProvider(
      PermissionService permissionService,
      RoleService roleService,
      AssignmentService assignmentService,
      PolicyService policyService,
      AuditService auditService) {
    this.permissionService = permissionService;
    this.roleService = roleService;
    this.assignmentService = assignmentService;
    this.policyService = policyService;
    this.auditService = auditService;
  }

  @Override
  @Transactional(readOnly = true)
  public SecurityIndicatorsResponse indicators() {
    return new SecurityIndicatorsResponse(
        new StateCounts(
            permissionService.findAll(0, COUNT_PAGE_SIZE, null, null).totalElements(),
            permissionService
                .findAll(0, COUNT_PAGE_SIZE, null, PermissionState.ACTIVE)
                .totalElements(),
            permissionService
                .findAll(0, COUNT_PAGE_SIZE, null, PermissionState.INACTIVE)
                .totalElements()),
        new StateCounts(
            roleService.findAll(0, COUNT_PAGE_SIZE, null).totalElements(),
            roleService.findAll(0, COUNT_PAGE_SIZE, RoleState.ACTIVE).totalElements(),
            roleService.findAll(0, COUNT_PAGE_SIZE, RoleState.INACTIVE).totalElements()),
        new StateCounts(
            assignmentService.findAll(0, COUNT_PAGE_SIZE, null, null, null, null).totalElements(),
            assignmentService
                .findAll(0, COUNT_PAGE_SIZE, null, null, null, AssignmentState.ACTIVE)
                .totalElements(),
            assignmentService
                .findAll(0, COUNT_PAGE_SIZE, null, null, null, AssignmentState.INACTIVE)
                .totalElements()),
        new PolicyStateCounts(
            policyService.findAll(0, COUNT_PAGE_SIZE, null).totalElements(),
            policyService.findAll(0, COUNT_PAGE_SIZE, PolicyState.DRAFT).totalElements(),
            policyService.findAll(0, COUNT_PAGE_SIZE, PolicyState.ACTIVE).totalElements(),
            policyService.findAll(0, COUNT_PAGE_SIZE, PolicyState.INACTIVE).totalElements()),
        new DecisionCounts(
            auditService.countDecisions(Decision.ALLOW),
            auditService.countDecisions(Decision.DENY)));
  }
}
