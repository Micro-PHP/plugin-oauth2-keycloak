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

use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;

/**
 * @author Stanislau Komar <head.trackingsoft@gmail.com>
 */
class ResourceOwner implements ResourceOwnerInterface
{
    /**
     * Raw response
     *
     * @var array
     */
    protected readonly array $response;

    /**
     * Creates new resource owner.
     *
     * @param array  $response
     */
    public function __construct(array $response = [])
    {
        $this->response = $response;
    }

    /**
     * Get resource owner id
     *
     * @return string|null
     */
    public function getId(): string|null
    {
        return $this->getTokenParameter('sub');
    }

    /**
     * Get resource owner email
     *
     * @return string|null
     */
    public function getEmail(): string|null
    {
        return $this->getTokenParameter('email');
    }

    /**
     * Get resource owner name
     *
     * @return string|null
     */
    public function getName(): string|null
    {
        return $this->getTokenParameter('name');
    }

    /**
     * @param string $parameter
     *
     * @return string|null
     */
    protected function getTokenParameter(string $parameter): string|null
    {
        $value = $this->response[$parameter] ?? null;
        if ($value !== null && !is_string($value)) {
            throw new IdentityProviderException(sprintf('Expected a string for userinfo claim "%s".', $parameter), 0, $this->response);
        }

        return $value;
    }

    /**
     * Return all the owner details available as an array.
     *
     * @return array
     */
    public function toArray(): array
    {
        return $this->response;
    }
}
