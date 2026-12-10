<?php

declare(strict_types=1);

/**
 * This file is part of the Micro framework package.
 *
 * (c) Stanislau Komar <head.trackingsoft@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Micro\Plugin\OAuth2\Client\Keycloak\Provider;

use League\OAuth2\Client\Grant\AbstractGrant;
use League\OAuth2\Client\Provider\AbstractProvider;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use League\OAuth2\Client\Token\AccessToken;
use League\OAuth2\Client\Tool\BearerAuthorizationTrait;
use Micro\Plugin\OAuth2\Client\Configuration\Provider\OAuth2ClientProviderConfigurationInterface;
use Micro\Plugin\Security\Facade\SecurityFacadeInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * @author Stanislau Komar <head.trackingsoft@gmail.com>
 */
class OAuth2Provider extends AbstractProvider
{
    use BearerAuthorizationTrait;

    private readonly SecurityFacadeInterface|UserInfoJwtDecoder $jwtDecoder;

    /**
     * @param KeycloakProviderConfigurationInterface $providerConfiguration
     */
    public function __construct(
        private readonly OAuth2ClientProviderConfigurationInterface $providerConfiguration,
        SecurityFacadeInterface|UserInfoJwtDecoder $securityFacade
    )
    {
        $this->jwtDecoder = $securityFacade;
        parent::__construct([
            'authServerUrl' =>  $this->providerConfiguration->getUrlAuthorization(),
            'clientId'  =>      $providerConfiguration->getClientId(),
            'clientSecret'  =>  $this->providerConfiguration->getClientSecret(),
            'redirectUri'   =>  $this->providerConfiguration->getUrlRedirect(),
        ],[]);
    }

    /**
     * {@inheritDoc}
     */
    public function getBaseAuthorizationUrl(): string
    {
        return $this->getBaseUrlWithRealm() . '/protocol/openid-connect/auth';
    }

    /**
     * {@inheritDoc}
     */
    public function getBaseAccessTokenUrl(array $params): string
    {
        return $this->getBaseUrlWithRealm() . '/protocol/openid-connect/token';
    }

    /**
     * {@inheritDoc}
     */
    public function getResourceOwnerDetailsUrl(AccessToken $token): string
    {
        return $this->getBaseUrlWithRealm() . '/protocol/openid-connect/userinfo';
    }

    /**
     * @return string
     */
    protected function getBaseUrlWithRealm(): string
    {
        return
            $this->providerConfiguration->getUrlAuthorization() .
            '/realms/' .
            $this->providerConfiguration->getRealm();
    }

    /**
     * {@inheritDoc}
     */
    protected function getDefaultScopes(): array
    {
        return $this->providerConfiguration->getScopesDefault();
    }

    /**
     * {@inheritDoc}
     */
    protected function parseResponse(ResponseInterface $response)
    {
        try {
            return parent::parseResponse($response);
        } catch (\UnexpectedValueException $error) {
            throw new IdentityProviderException($error->getMessage(), $response->getStatusCode(), (string) $response->getBody());
        }
    }

    protected function checkResponse(ResponseInterface $response, $data): void
    {
        $status = $response->getStatusCode();
        if (!is_array($data)) {
            throw new IdentityProviderException('Expected an OAuth2 response object.', $status, $data);
        }

        $error = $data['error'] ?? null;
        if (($error === null || $error === '') && $status < 400) {
            return;
        }

        if (!is_string($error) || $error === '') {
            throw new IdentityProviderException('Invalid OAuth2 error response.', $status, $data);
        }
        if (isset($data['error_description']) && is_string($data['error_description'])) {
            $error .= ': ' . $data['error_description'];
        }

        throw new IdentityProviderException($error, $status, $data);
    }

    protected function createAccessToken(array $response, AbstractGrant $grant)
    {
        if (!is_string($response['access_token'] ?? null)) {
            throw new IdentityProviderException('Expected a string access_token in the token response.', 0, $response);
        }

        try {
            return parent::createAccessToken($response, $grant);
        } catch (\InvalidArgumentException $error) {
            throw new IdentityProviderException($error->getMessage(), 0, $response);
        }
    }

    /**
     * {@inheritDoc}
     */
    public function getResourceOwner(AccessToken $token): ResourceOwnerInterface
    {
        $response = $this->fetchResourceOwnerDetails($token);
        if (array_key_exists('jwt', $response)) {
            if (!is_string($response['jwt'])) {
                throw new IdentityProviderException('Expected a signed JWT string in userinfo.', 0, $response);
            }
            $response = $response['jwt'];
        }

        $response = $this->decryptResponse($response);

        return $this->createResourceOwner($response, $token);
    }

    /**
     * Verifies a signed response or returns the plain JSON profile.
     *
     * @param  string|array $response
     *
     * @return array|null
     */
    public function decryptResponse(string|array $response): array|null
    {
        if (!is_string($response)) {
            return $response;
        }

        if ($this->jwtDecoder instanceof UserInfoJwtDecoder) {
            return $this->jwtDecoder->decode($response);
        }

        return $this->jwtDecoder
            ->decodeToken($response)
            ->getParameters();
    }

    /**
     * {@inheritDoc}
     */
    protected function getScopeSeparator(): string
    {
        return $this->providerConfiguration->getScopesSeparator();
    }

    /**
     * {@inheritDoc}
     */
    protected function createResourceOwner(array $response, AccessToken $token): ResourceOwnerInterface
    {
        return new ResourceOwner($response);
    }
}
