package fr.ece.security_service.configs;

import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Politique de retention des journaux d'audit (OPEN-SEC-08, option 2 : duree par type). Valeurs
 * parametrables par profil et validees au demarrage (R41). L'enforcement (purge/archivage) reste a
 * implementer en S7 ; ce bean est la source de verite de la politique.
 */
@ConfigurationProperties(prefix = "security.audit.retention")
@Validated
public record AuditRetentionProperties(
    @Min(1) int changeAuditDays, @Min(1) int decisionAuditDays) {}
