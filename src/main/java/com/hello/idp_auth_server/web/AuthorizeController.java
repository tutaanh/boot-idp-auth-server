package com.hello.idp_auth_server.web;

import java.net.URI;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

import com.hello.idp_auth_server.exception.OAuthException;
import com.hello.idp_auth_server.model.AuthorizeRequest;
import com.hello.idp_auth_server.model.UserProfile;
import com.hello.idp_auth_server.service.AuthorizationService;
import com.hello.idp_auth_server.service.UserDirectory;

@Controller
public class AuthorizeController {

    private static final Logger log = LoggerFactory.getLogger(AuthorizeController.class);

    private final AuthorizeRequestValidator authorizeRequestValidator;
    private final AuthorizationService authorizationService;
    private final UserDirectory userDirectory;

    public AuthorizeController(
            AuthorizeRequestValidator authorizeRequestValidator,
            AuthorizationService authorizationService,
            UserDirectory userDirectory) {
        this.authorizeRequestValidator = authorizeRequestValidator;
        this.authorizationService = authorizationService;
        this.userDirectory = userDirectory;
    }

    @GetMapping("/authorize")
    public Object authorize(
            @RequestParam("response_type") String responseType,
            @RequestParam("client_id") String clientId,
            @RequestParam("redirect_uri") String redirectUri,
            @RequestParam(value = "scope", required = false) String scope,
            @RequestParam("state") String state,
            @RequestParam(value = "nonce", required = false) String nonce,
            @RequestParam("code_challenge") String codeChallenge,
            @RequestParam("code_challenge_method") String codeChallengeMethod,
            Model model) {
        log.debug(
                "[GET /authorize] clientId={} redirectUri={} responseType={} scope={} statePresent={} noncePresent={} challengeMethod={} challengePresent={}",
                clientId,
                redirectUri,
                responseType,
                scope,
                state != null && !state.isBlank(),
                nonce != null && !nonce.isBlank(),
                codeChallengeMethod,
                codeChallenge != null && !codeChallenge.isBlank());

        AuthorizeRequest request = new AuthorizeRequest(
                responseType,
                clientId,
                redirectUri,
                scope,
                state,
                nonce,
                codeChallenge,
                codeChallengeMethod);

        Optional<String> validationError = authorizeRequestValidator.validate(request);
        if (validationError.isPresent()) {
            log.debug("[GET /authorize] validation failed error={}", validationError.get());
            return redirectOrBadRequest(request, validationError.get());
        }

        log.debug("[GET /authorize] ok — showing login form");
        populateLoginModel(model, request, null);
        return "login";
    }

    @PostMapping("/login")
    public Object login(
            @RequestParam("email") String email,
            @RequestParam("password") String password,
            @RequestParam("response_type") String responseType,
            @RequestParam("client_id") String clientId,
            @RequestParam("redirect_uri") String redirectUri,
            @RequestParam(value = "scope", required = false) String scope,
            @RequestParam("state") String state,
            @RequestParam(value = "nonce", required = false) String nonce,
            @RequestParam("code_challenge") String codeChallenge,
            @RequestParam("code_challenge_method") String codeChallengeMethod,
            Model model) {
        log.debug(
                "[POST /login] email={} clientId={} redirectUri={} responseType={} scope={} statePresent={} challengeMethod={}",
                email,
                clientId,
                redirectUri,
                responseType,
                scope,
                state != null && !state.isBlank(),
                codeChallengeMethod);

        AuthorizeRequest request = new AuthorizeRequest(
                responseType,
                clientId,
                redirectUri,
                scope,
                state,
                nonce,
                codeChallenge,
                codeChallengeMethod);

        Optional<String> validationError = authorizeRequestValidator.validate(request);
        if (validationError.isPresent()) {
            log.debug("[POST /login] validation failed error={}", validationError.get());
            return redirectOrBadRequest(request, validationError.get());
        }

        Optional<UserProfile> user = userDirectory.authenticate(email, password);
        if (user.isEmpty()) {
            log.debug("[POST /login] authentication failed for email={}", email);
            populateLoginModel(model, request, "Invalid email or password.");
            return "login";
        }

        String code = authorizationService.createAuthorizationCode(request, user.get());
        URI redirectTarget = authorizeRequestValidator.buildSuccessRedirect(request, code);
        log.debug(
                "[POST /login] success sub={} preferredUsername={} codePresent={} redirectTo={}",
                user.get().sub(),
                user.get().preferredUsername(),
                code != null && !code.isBlank(),
                redirectTarget);
        return new RedirectView(redirectTarget.toString());
    }

    private Object redirectOrBadRequest(AuthorizeRequest request, String error) {
        if (request.redirectUri() != null
                && !request.redirectUri().isBlank()
                && request.state() != null
                && !request.state().isBlank()) {
            URI redirectTarget = authorizeRequestValidator.buildErrorRedirect(request, error);
            log.debug("[authorize error redirect] error={} location={}", error, redirectTarget);
            return new RedirectView(redirectTarget.toString());
        }
        log.debug("[authorize error] cannot redirect — throwing OAuthException error={}", error);
        throw new OAuthException(error, "Invalid authorize request: " + error);
    }

    private static void populateLoginModel(Model model, AuthorizeRequest request, String errorMessage) {
        model.addAttribute("errorMessage", errorMessage);
        model.addAttribute("responseType", request.responseType());
        model.addAttribute("clientId", request.clientId());
        model.addAttribute("redirectUri", request.redirectUri());
        model.addAttribute("scope", request.scope());
        model.addAttribute("state", request.state());
        model.addAttribute("nonce", request.nonce());
        model.addAttribute("codeChallenge", request.codeChallenge());
        model.addAttribute("codeChallengeMethod", request.codeChallengeMethod());
    }
}
