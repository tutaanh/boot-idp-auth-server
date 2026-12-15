package com.hello.idp_auth_server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.hello.idp_auth_server.crypto.SigningKeyStore;

@SpringBootTest
class SsoFlowIntegrationTest {

	private static final Pattern CODE_PATTERN = Pattern.compile("code=([0-9a-f]+)");

	@Autowired
	private WebApplicationContext context;

	@Autowired
	private SigningKeyStore signingKeyStore;

	@Test
	void fullAuthorizationCodeFlow() throws Exception {
		MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		String challenge = s256Challenge(verifier);
		String state = "test-state-value";
		String redirectUri = "http://localhost:3000/auth/sso/callback";

		mockMvc.perform(get("/authorize")
						.param("response_type", "code")
						.param("client_id", "litellm-test")
						.param("redirect_uri", redirectUri)
						.param("scope", "openid profile email offline_access")
						.param("state", state)
						.param("nonce", "test-nonce")
						.param("code_challenge", challenge)
						.param("code_challenge_method", "S256"))
				.andExpect(status().isOk());

		MvcResult loginResult = mockMvc.perform(post("/login")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("email", "test@example.com")
						.param("password", "test123")
						.param("response_type", "code")
						.param("client_id", "litellm-test")
						.param("redirect_uri", redirectUri)
						.param("scope", "openid profile email offline_access")
						.param("state", state)
						.param("nonce", "test-nonce")
						.param("code_challenge", challenge)
						.param("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Location", org.hamcrest.Matchers.containsString("code=")))
				.andReturn();

		String location = loginResult.getResponse().getHeader("Location");
		assertThat(location).isNotNull();
		URI callbackUri = URI.create(location);
		assertThat(callbackUri.getQuery()).contains("state=" + state);

		String code = extractQueryParam(callbackUri.getQuery(), "code");
		assertThat(code).isNotBlank();

		MvcResult tokenResult = mockMvc.perform(post("/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", redirectUri)
						.param("client_id", "litellm-test")
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty())
				.andExpect(jsonPath("$.token_type").value("Bearer"))
				.andExpect(jsonPath("$.expires_in").value(3600))
				.andExpect(jsonPath("$.id_token").isNotEmpty())
				.andExpect(jsonPath("$.scope").value("openid profile email offline_access"))
				.andReturn();

		String idToken = extractJsonString(tokenResult.getResponse().getContentAsString(), "id_token");
		assertThat(idToken).contains(".");
		assertThat(decodeJwtHeader(idToken)).contains("RS256");
		assertThat(verifyRs256Signature(idToken, signingKeyStore)).isTrue();

		mockMvc.perform(get("/.well-known/jwks.json"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.keys[0].kty").value("RSA"))
				.andExpect(jsonPath("$.keys[0].alg").value("RS256"))
				.andExpect(jsonPath("$.keys[0].use").value("sig"))
				.andExpect(jsonPath("$.keys[0].kid").value(signingKeyStore.getKeyId()));

		String accessToken = extractJsonString(tokenResult.getResponse().getContentAsString(), "access_token");

		mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.sub").value("test"))
				.andExpect(jsonPath("$.email").value("test@example.com"))
				.andExpect(jsonPath("$.name").value("Local Test User"))
				.andExpect(jsonPath("$.displayName").value("Local Test User"))
				.andExpect(jsonPath("$.preferred_username").value("test"))
				.andExpect(jsonPath("$.username").value("test"))
				.andExpect(jsonPath("$.fullname").value("Local Test User"))
				.andExpect(jsonPath("$.roles").isArray())
				.andExpect(jsonPath("$.staff_code").value("100001"))
				.andExpect(jsonPath("$.company_title").value("Software Engineer"))
				.andExpect(jsonPath("$.phone").value("0900000001"));
	}

	private static String s256Challenge(String verifier) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	private static String extractQueryParam(String query, String name) {
		Matcher matcher = CODE_PATTERN.matcher(query);
		if (matcher.find()) {
			return matcher.group(1);
		}
		for (String part : query.split("&")) {
			String[] pieces = part.split("=", 2);
			if (pieces.length == 2 && pieces[0].equals(name)) {
				return pieces[1];
			}
		}
		return "";
	}

	private static String extractJsonString(String json, String field) {
		Pattern pattern = Pattern.compile("\"" + field + "\"\\s*:\\s*\"([^\"]+)\"");
		Matcher matcher = pattern.matcher(json);
		assertThat(matcher.find()).isTrue();
		return matcher.group(1);
	}

	private static String decodeJwtHeader(String jwt) {
		String headerSegment = jwt.split("\\.")[0];
		return new String(Base64.getUrlDecoder().decode(headerSegment), StandardCharsets.UTF_8);
	}

	private static boolean verifyRs256Signature(String jwt, SigningKeyStore signingKeyStore) throws Exception {
		String[] parts = jwt.split("\\.");
		assertThat(parts).hasSize(3);

		Signature verifier = Signature.getInstance("SHA256withRSA");
		verifier.initVerify(signingKeyStore.getPublicKey());
		verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
		return verifier.verify(Base64.getUrlDecoder().decode(parts[2]));
	}
}
