package fr.ece.security_service.configs;

import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration transverse du module audit : horloge applicative (UTC) et politique de retention.
 */
@Configuration
@EnableConfigurationProperties(AuditRetentionProperties.class)
public class AuditConfig {

  /** Horloge applicative en UTC (R24) ; injectable pour rendre les horodatages testables. */
  @Bean
  public Clock applicationClock() {
    return Clock.systemUTC();
  }
}
