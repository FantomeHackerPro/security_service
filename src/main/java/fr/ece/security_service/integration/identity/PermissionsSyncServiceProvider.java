package fr.ece.security_service.integration.identity;

import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.integration.identity.dtos.response.PermissionsResyncResponse;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Implementation de {@link PermissionsSyncService} : calcule les codes de permission effectifs a la
 * portee {@code PLATFORM} via {@code AssignmentService} puis les publie chez Identity. Chaque
 * publication est isolee (best-effort) : un echec est compte et journalise sans propager.
 */
@Slf4j
@Service
public class PermissionsSyncServiceProvider implements PermissionsSyncService {

  private final AssignmentService assignmentService;
  private final IdentityPermissionsClient identityPermissionsClient;
  private final MeterRegistry meterRegistry;

  public PermissionsSyncServiceProvider(
      AssignmentService assignmentService,
      IdentityPermissionsClient identityPermissionsClient,
      MeterRegistry meterRegistry) {
    this.assignmentService = assignmentService;
    this.identityPermissionsClient = identityPermissionsClient;
    this.meterRegistry = meterRegistry;
  }

  @Override
  public void publishForSubject(String subjectId) {
    publishQuietly(subjectId);
  }

  @Override
  public void publishForRole(UUID roleId) {
    for (String subjectId : assignmentService.findActiveSubjectIdsByRoleId(roleId)) {
      publishForSubject(subjectId);
    }
  }

  @Override
  public PermissionsResyncResponse resyncAll() {
    List<String> subjects = assignmentService.findAllActiveSubjectIds();
    int published = 0;
    int failed = 0;
    for (String subjectId : subjects) {
      if (publishQuietly(subjectId)) {
        published++;
      } else {
        failed++;
      }
    }
    return new PermissionsResyncResponse(subjects.size(), published, failed);
  }

  /**
   * Variante de {@link #publishForSubject} retournant le resultat pour les statistiques de
   * resynchronisation.
   */
  private boolean publishQuietly(String subjectId) {
    try {
      List<String> codes =
          assignmentService.effectiveRights(subjectId, ScopeType.PLATFORM, null).permissionCodes();
      identityPermissionsClient.publishPermissions(subjectId, codes);
      record("success");
      return true;
    } catch (Exception ex) {
      record("failure");
      log.warn(
          "Permissions republish failed for subject (best-effort): {}",
          ex.getClass().getSimpleName());
      return false;
    }
  }

  private void record(String outcome) {
    meterRegistry.counter("security.identity.permissions.publish", "outcome", outcome).increment();
  }
}
