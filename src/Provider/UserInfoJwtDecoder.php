<?php

declare(strict_types=1);

namespace Micro\Plugin\OAuth2\Client\Keycloak\Provider;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Micro\Framework\Kernel\Configuration\ApplicationConfigurationInterface;
use Micro\Framework\Kernel\Configuration\Exception\InvalidConfigurationException;

final class UserInfoJwtDecoder
{
    private const ALGORITHM = 'SECURITY_TOKEN_PROVIDER_DEFAULT_ALGORITHM';
    private const PUBLIC_KEY = 'SECURITY_TOKEN_PROVIDER_DEFAULT_PUBLIC';
    private const SECRET = 'SECURITY_TOKEN_PROVIDER_DEFAULT_SECRET';

    public function __construct(private readonly ApplicationConfigurationInterface $configuration)
    {
    }

    public function decode(string $jwt): array
    {
        $algorithm = $this->configuration->get(self::ALGORITHM, 'HS256', false);
        if (!is_string($algorithm) || !isset(JWT::$supported_algs[$algorithm])) {
            throw new InvalidConfigurationException(sprintf('Configuration key "%s" must specify a supported JWT algorithm.', self::ALGORITHM));
        }

        $setting = self::PUBLIC_KEY;
        $key = $this->configuration->get($setting, null, $algorithm === 'HS256');
        if ($algorithm === 'HS256' && ($key === null || $key === '')) {
            $setting = self::SECRET;
            $key = $this->configuration->get($setting, null, false);
        }
        if (!is_string($key)) {
            throw new InvalidConfigurationException(sprintf('Configuration key "%s" must be a string.', $setting));
        }
        $key = $this->readKey($key, $setting);
        if (str_starts_with($algorithm, 'HS') && preg_match('/-----BEGIN [A-Z0-9 ]+-----/', $key) === 1) {
            throw new InvalidConfigurationException(sprintf('A PEM verification key in "%s" requires an asymmetric signing algorithm.', $setting));
        }

        return (array) JWT::decode($jwt, new Key($key, $algorithm));
    }

    private function readKey(string $value, string $setting): string
    {
        if (is_file($value)) {
            $contents = @file_get_contents($value);
            if ($contents !== false && $contents !== '') {
                return $contents;
            }
        } elseif (strncasecmp($value, 'file://', 7) !== 0) {
            return $value;
        }

        throw new InvalidConfigurationException(sprintf('The verification key file for "%s" must be readable and non-empty.', $setting));
    }
}
