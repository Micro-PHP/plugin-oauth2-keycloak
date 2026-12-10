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

namespace Micro\Plugin\OAuth2\Client\Keycloak\Configuration\Provider;

use Micro\Framework\Kernel\Configuration\Exception\InvalidConfigurationException;
use Micro\Plugin\OAuth2\Client\Configuration\Provider\OAuth2ClientProviderConfiguration;
use Micro\Plugin\OAuth2\Client\Keycloak\Provider\KeycloakProviderConfigurationInterface;

/**
 * @author Stanislau Komar <head.trackingsoft@gmail.com>
 */
class ProviderConfiguration extends OAuth2ClientProviderConfiguration implements KeycloakProviderConfigurationInterface
{
    const CFG_REALM = 'MICRO_OAUTH2_%s_REALM';
    const CFG_SCOPES = 'MICRO_OAUTH2_%s_SCOPES';

    /**
     * {@inheritDoc}
     */
    public function getRealm(): string
    {
        $realm = $this->get(self::CFG_REALM, 'micro', false);
        if (!is_string($realm)) {
            throw new InvalidConfigurationException(sprintf('Configuration key "%s" must be a string.', $this->cfg(self::CFG_REALM)));
        }

        return $realm;
    }

    /**
     * {@inheritDoc}
     */
    public function getScopesDefault(): array
    {
        $scopes = $this->get(self::CFG_SCOPES, 'email,profile');
        if (is_string($scopes)) {
            return $this->explodeStringToArray($scopes);
        }
        if (!is_array($scopes) || array_filter($scopes, 'is_string') !== $scopes) {
            throw new InvalidConfigurationException(sprintf('Configuration key "%s" must contain a string or an array of strings.', $this->cfg(self::CFG_SCOPES)));
        }

        return $scopes;
    }

    /**
     * {@inheritDoc}
     */
    public function getScopesSeparator(): string
    {
        return ' ';
    }

    public function getSecurityProvider(): string|null
    {
        return null;
    }
}
