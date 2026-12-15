package com.hello.idp_auth_server.web;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import com.hello.idp_auth_server.model.AuthorizeRequest;
import com.hello.idp_auth_server.service.ClientRegistry;

@Service
public class AuthorizeRequestValidator {

	private final ClientRegistry clientRegistry;

	public AuthorizeRequestValidator(ClientRegistry clientRegistry) {
		this.clientRegistry = clientRegistry;
	}

	public Optional<String> validate(AuthorizeRequest request) {
		if (!"code".equals(request.responseType())) {
			return Optional.of("unsupported_response_type");
		}
		if (request.clientId() == null || request.clientId().isBlank()) {
			return Optional.of("invalid_request");
		}
		if (request.redirectUri() == null || request.redirectUri().isBlank()) {
			return Optional.of("invalid_request");
		}
		if (request.state() == null || request.state().isBlank()) {
			return Optional.of("invalid_request");
		}
		if (request.codeChallenge() == null || request.codeChallenge().isBlank()) {
			return Optional.of("invalid_request");
		}
		if (!"S256".equals(request.codeChallengeMethod())) {
			return Optional.of("invalid_request");
		}
		if (clientRegistry.findClient(request.clientId()).isEmpty()) {
			return Optional.of("unauthorized_client");
		}
		if (!clientRegistry.isRedirectUriAllowed(request.clientId(), request.redirectUri())) {
			return Optional.of("invalid_request");
		}
		return Optional.empty();
	}

	public URI buildErrorRedirect(AuthorizeRequest request, String error) {
		Map<String, String> params = new LinkedHashMap<>();
		params.put("error", error);
		if (request.state() != null && !request.state().isBlank()) {
			params.put("state", request.state());
		}
		return UriComponentsBuilder.fromUriString(request.redirectUri())
				.replaceQuery(null)
				.queryParams(toMultiValueMap(params))
				.build(true)
				.toUri();
	}

	public URI buildSuccessRedirect(AuthorizeRequest request, String code) {
		Map<String, String> params = new LinkedHashMap<>();
		params.put("code", code);
		params.put("state", request.state());
		return UriComponentsBuilder.fromUriString(request.redirectUri())
				.replaceQuery(null)
				.queryParams(toMultiValueMap(params))
				.build(true)
				.toUri();
	}

	private static MultiValueMap<String, String> toMultiValueMap(Map<String, String> params) {
		LinkedMultiValueMap<String, String> map = new LinkedMultiValueMap<>();
		params.forEach(map::add);
		return map;
	}
}
