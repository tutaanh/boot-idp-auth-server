package com.hello.idp_auth_server.service;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.hello.idp_auth_server.config.IdpProperties;

@Service
public class ClientRegistry {

    private final Map<String, IdpProperties.Client> clientsById;

    public ClientRegistry(IdpProperties properties) {
        Map<String, IdpProperties.Client> clients = new ConcurrentHashMap<>();
        for (IdpProperties.Client client : properties.getClients()) {
            clients.putIfAbsent(client.getClientId(), client);
        }
        this.clientsById = Map.copyOf(clients);
    }

    public Optional<IdpProperties.Client> findClient(String clientId) {
        return Optional.ofNullable(clientsById.get(clientId));
    }

    public boolean isRedirectUriAllowed(String clientId, String redirectUri) {
        return findClient(clientId)
                .map(client -> client.getRedirectUris().contains(redirectUri))
                .orElse(false);
    }
}
