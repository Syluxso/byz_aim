package com.nyberg.iam.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nyberg.iam.domain.Client;
import com.nyberg.iam.domain.User;
import com.nyberg.iam.dto.ForgotPasswordRequest;
import com.nyberg.iam.events.PasswordResetRequestedApplicationEvent;
import com.nyberg.iam.repository.PasswordResetTokenRepository;
import com.nyberg.iam.repository.RefreshTokenRepository;
import com.nyberg.iam.repository.TokenEventRepository;
import com.nyberg.iam.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** BYZ-72: a forgot-password request must never write the reset link or its token to the log. */
class PasswordResetLogTest {

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final Logger logger = (Logger) LoggerFactory.getLogger(PasswordResetService.class);

    @BeforeEach
    void attach() {
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detach() {
        logger.detachAppender(appender);
    }

    @Test
    void resetLinkIsSentButNeverLogged() {
        UUID orgId = UUID.randomUUID();
        Client client = Client.builder().id(UUID.randomUUID()).clientId("byz-managed-front")
                .organizationId(orgId).appBaseUrl("https://app.example.org").build();
        User user = User.builder().id(UUID.randomUUID()).organizationId(orgId).tenantId(UUID.randomUUID())
                .email("person@example.org").name("Person").build();

        AuthService auth = mock(AuthService.class);
        UserRepository users = mock(UserRepository.class);
        ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
        when(auth.requireActiveClient("byz-managed-front")).thenReturn(client);
        when(users.findByOrganizationIdAndEmailIgnoreCaseAndActiveTrue(eq(orgId), eq("person@example.org")))
                .thenReturn(Optional.of(user));

        PasswordResetService service = new PasswordResetService(auth, users,
                mock(PasswordResetTokenRepository.class), mock(RefreshTokenRepository.class),
                mock(TokenEventRepository.class), mock(PasswordEncoder.class), events);
        ReflectionTestUtils.setField(service, "passwordResetTtlSeconds", 3600L);
        ReflectionTestUtils.setField(service, "appPublicBaseUrl", "http://localhost:4200");

        service.forgotPassword(new ForgotPasswordRequest("person@example.org", "byz-managed-front"));

        // The email still gets the link.
        ArgumentCaptor<ApplicationEvent> sent = ArgumentCaptor.forClass(ApplicationEvent.class);
        verify(events).publishEvent(sent.capture());
        String payload = String.valueOf(((PasswordResetRequestedApplicationEvent) sent.getValue()).getPayload());
        assertTrue(payload.contains("https://app.example.org/reset-password?token="), payload);

        // The log does not.
        assertFalse(appender.list.isEmpty(), "expected the issue line to be logged");
        for (ILoggingEvent e : appender.list) {
            String line = e.getFormattedMessage();
            assertFalse(line.contains("token="), line);
            assertFalse(line.contains("reset-password"), line);
            assertFalse(line.contains("app.example.org"), line);
        }
    }
}
