package fr.ece.security_service.audit.events;

import fr.ece.security_service.audit.dtos.response.SecuritySignalResponse;

/**
 * Signal de securite publie en memoire apres l'enregistrement d'un signal (changement de droits ou
 * decision). Permet a des adaptateurs (notification, journal, metrique) de reagir sans
 * infrastructure externe ({@code SEC-C02}). Un ecouteur doit etre declare
 * {@code @TransactionalEventListener(AFTER_COMMIT)} et ne jamais effectuer d'appel reseau dans la
 * transaction SQL ({@code R7}, {@code R43}).
 */
public record SecuritySignalPublishedEvent(SecuritySignalResponse signal) {}
