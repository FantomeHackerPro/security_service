package fr.ece.security_service.support;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Base des tests d'integration : PostgreSQL reel via Testcontainers (R45), jamais de base en
 * memoire. Conteneur demarre une seule fois pour tout le JVM (mode « singleton » preconise par
 * Testcontainers) : le champ n'est volontairement pas annote {@code @Container} afin que le cycle
 * de vie du conteneur ne soit pas lie a celui d'une classe de test, ce qui permet a Spring de
 * reutiliser le meme contexte applicatif entre classes sans pointer vers un conteneur arrete. Ryuk
 * supprime le conteneur a la fin du JVM. Les tests sont ignores si Docker est indisponible dans
 * l'environnement.
 */
@SpringBootTest
@ActiveProfiles("test")
@Testcontainers(disabledWithoutDocker = true)
public abstract class AbstractIntegrationTest {

  static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine");

  static {
    POSTGRES.start();
  }

  @DynamicPropertySource
  static void datasourceProperties(DynamicPropertyRegistry registry) {
    registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
    registry.add("spring.datasource.username", POSTGRES::getUsername);
    registry.add("spring.datasource.password", POSTGRES::getPassword);
  }
}
