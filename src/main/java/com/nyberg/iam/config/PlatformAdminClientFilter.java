package com.nyberg.iam.config;

import com.nyberg.iam.admin.AdminAuth;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Operator admin routes accept only a token minted for the {@code byz-admin} client.
 * Login, {@code /api/v1/me}, api-keys, and oauth stay on whatever client the product uses.
 *
 * <p>Two product callers keep their own client id. Directory dual-writes the signed-in
 * user's token onto {@code PUT .../org-role} and {@code PUT}/{@code DELETE .../tenant-roles/{tenantId}}.
 * An organization service updates its own users on {@code PATCH .../users/{userId}},
 * {@code POST .../password}, {@code POST .../invalidate}, and {@code POST .../restore};
 * those handlers still reject a token whose organization does not match the path,
 * unless the client is {@code byz-admin}. Every other {@code /api/v1/admin/**} route
 * is operator-only.
 */
public class PlatformAdminClientFilter extends OncePerRequestFilter {

    private static final String UUID = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    private static final String USER_PATH = "^/api/v1/admin/iam/orgs/" + UUID + "/users/" + UUID;

    private static final Pattern ORG_ROLE = Pattern.compile(USER_PATH + "/org-role$");
    private static final Pattern TENANT_ROLES = Pattern.compile(USER_PATH + "/tenant-roles/" + UUID + "$");
    private static final Pattern ORG_USER = Pattern.compile(USER_PATH + "$");
    private static final Pattern ORG_USER_PASSWORD = Pattern.compile(USER_PATH + "/password$");
    private static final Pattern ORG_USER_INVALIDATE = Pattern.compile(USER_PATH + "/invalidate$");
    private static final Pattern ORG_USER_RESTORE = Pattern.compile(USER_PATH + "/restore$");

    static boolean isOperatorAdminPath(String path) {
        return path != null && (path.equals("/api/v1/admin") || path.startsWith("/api/v1/admin/"));
    }

    /**
     * Product callers that already authenticate as their own client. Do not require byz-admin.
     */
    static boolean isProductAdminCall(String method, String path) {
        if (method == null || path == null) {
            return false;
        }
        String verb = method.toUpperCase(Locale.ROOT);
        if ("PUT".equals(verb) && ORG_ROLE.matcher(path).matches()) {
            return true;
        }
        if (("PUT".equals(verb) || "DELETE".equals(verb)) && TENANT_ROLES.matcher(path).matches()) {
            return true;
        }
        if ("PATCH".equals(verb) && ORG_USER.matcher(path).matches()) {
            return true;
        }
        return "POST".equals(verb) && (
                ORG_USER_PASSWORD.matcher(path).matches()
                        || ORG_USER_INVALIDATE.matcher(path).matches()
                        || ORG_USER_RESTORE.matcher(path).matches());
    }

    static String requestPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) {
            return "";
        }
        String context = request.getContextPath();
        if (context != null && !context.isEmpty() && uri.startsWith(context)) {
            uri = uri.substring(context.length());
        }
        int semi = uri.indexOf(';');
        if (semi >= 0) {
            uri = uri.substring(0, semi);
        }
        return uri;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String path = requestPath(request);
        if (!isOperatorAdminPath(path) || isProductAdminCall(request.getMethod(), path)) {
            filterChain.doFilter(request, response);
            return;
        }

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            // Missing or non-JWT callers are rejected by the security chain (401).
            filterChain.doFilter(request, response);
            return;
        }

        String clientId = jwt.getClaimAsString("client_id");
        if (AdminAuth.PLATFORM_CLIENT_ID.equals(clientId)) {
            filterChain.doFilter(request, response);
            return;
        }

        writeForbidden(response);
    }

    private static void writeForbidden(HttpServletResponse response) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.getWriter().write(
                "{\"title\":\"Forbidden\",\"status\":403,\"detail\":\"Admin calls require the byz-admin client\"}");
    }
}
