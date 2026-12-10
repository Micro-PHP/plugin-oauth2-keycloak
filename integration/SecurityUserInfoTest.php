<?php

declare(strict_types=1);

namespace Micro\Plugin\OAuth2\Client\Keycloak\Tests;

use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\SignatureInvalidException;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use League\OAuth2\Client\Token\AccessToken;
use Micro\Plugin\OAuth2\Client\Facade\Oauth2ClientFacadeInterface;
use Micro\Plugin\Security\Facade\SecurityFacadeInterface;
use PHPUnit\Framework\TestCase;

final class SecurityUserInfoTest extends TestCase
{
    private \OpenSSLAsymmetricKey $realm;
    private string $publicPem;

    protected function setUp(): void
    {
        $this->realm = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $this->publicPem = openssl_pkey_get_details($this->realm)['key'];
    }

    public function testReadsSignedClaimsUsingOnlyTheSecurityFacadesRealmKey(): void
    {
        $claims = ['sub' => 'realm-user', 'email' => 'user@example.org'];
        $jwt = JWT::encode($claims, $this->realm, 'RS256');
        $file = tempnam(sys_get_temp_dir(), 'realm-pem-');
        try {
            file_put_contents($file, $this->publicPem);
            $owner = $this->owner($jwt, 'file://' . $file);
            self::assertSame('realm-user', $owner->getId());
            self::assertSame($claims, $owner->toArray());
        } finally {
            unlink($file);
        }
    }

    public function testPropagatesAnExpiredProfileFromSecurity(): void
    {
        $jwt = JWT::encode(['sub' => 'user', 'exp' => time() - 60], $this->realm, 'RS256');
        $this->expectException(ExpiredException::class);
        $this->owner($jwt, $this->publicPem);
    }

    public function testPropagatesSignatureFailureEvenWhenTheAdapterHasADifferentKey(): void
    {
        $otherRealm = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $jwt = JWT::encode(['sub' => 'other-user'], $otherRealm, 'RS256');

        $this->expectException(SignatureInvalidException::class);
        $this->owner($jwt, $this->publicPem, [
            'SECURITY_TOKEN_PROVIDER_DEFAULT_ALGORITHM' => 'RS256',
            'SECURITY_TOKEN_PROVIDER_DEFAULT_PUBLIC' => openssl_pkey_get_details($otherRealm)['key'],
        ]);
    }

    private function owner(string $jwt, string $securityKey, array $adapterSettings = []): ResourceOwnerInterface
    {
        $boot = require __DIR__ . '/../tests/Fixture/application.php';
        $kernel = $boot($adapterSettings, [
            'SECURITY_TOKEN_PROVIDER_DEFAULT_ALGORITHM' => 'RS256',
            'SECURITY_TOKEN_PROVIDER_DEFAULT_PUBLIC' => $securityKey,
        ]);
        self::assertTrue($kernel->container()->has(SecurityFacadeInterface::class));
        $provider = $kernel->container()->get(Oauth2ClientFacadeInterface::class)->getProvider('portal');

        $transport = new MockHandler([new Response(200, ['Content-Type' => 'application/json'],
            json_encode(['jwt' => $jwt, 'sub' => 'outer-profile'], JSON_THROW_ON_ERROR)
        )]);
        $provider->setHttpClient(new Client(['handler' => HandlerStack::create($transport)]));

        return $provider->getResourceOwner(new AccessToken(['access_token' => 'test-token']));
    }
}
