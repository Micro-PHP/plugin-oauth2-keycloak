# Keycloak OAuth2 provider for Micro

Register `OAuth2ClientPlugin` and `OAuth2KeycloakProviderPlugin` in the application. Set `MICRO_OAUTH2_<NAME>_TYPE` to `keycloak` and `MICRO_OAUTH2_<NAME>_REALM` to the Keycloak realm. The provider uses that realm for authorization, token exchange, and userinfo.

## Signed userinfo

Plain JSON profiles work with the OAuth2 configuration alone. For a JSON response with a `jwt` field, configure the verification algorithm and key used by the realm. An RSA configuration can use a local PEM file.

```dotenv
SECURITY_TOKEN_PROVIDER_DEFAULT_ALGORITHM=RS256
SECURITY_TOKEN_PROVIDER_DEFAULT_PUBLIC=file:///run/secrets/keycloak-realm.pem
```

The adapter reads the same default-provider settings as Micro Security. `SECURITY_TOKEN_PROVIDER_DEFAULT_PUBLIC` takes precedence. With the default `HS256` algorithm, `SECURITY_TOKEN_PROVIDER_DEFAULT_SECRET` supplies the shared key when `PUBLIC` is empty. HS256 requires an explicitly configured secret of at least 32 bytes. Verification accepts inline keys and existing key files. Use a `file://` URI when a missing file must raise a configuration error.

Version 1.6 uses `firebase/php-jwt` 7.x for verification and continues to honor a registered `SecurityFacadeInterface`. Applications that explicitly require `micro/plugin-security` 1.0 need a compatible version of that package before they can use both, because 1.0 requires JWT 6.x.

## Registering Keycloak on Micro 1.7

On Micro 1.7.0, register the adapter through the OAuth2 client before the kernel compiles its container. Supply the OAuth2 client credentials, server URL, realm, and JWT verification settings for `portal` in `$settings`. Give the kernel write access to `var/proxy`.

```php
use Micro\Framework\Kernel\AppModeEnum;
use Micro\Framework\Kernel\Configuration\DefaultApplicationConfiguration;
use Micro\Framework\Kernel\Kernel;
use Micro\Plugin\OAuth2\Client\Facade\Oauth2ClientFacadeInterface;
use Micro\Plugin\OAuth2\Client\Keycloak\OAuth2KeycloakProviderPlugin;
use Micro\Plugin\OAuth2\Client\OAuth2ClientBootstrap;
use Micro\Plugin\Security\SecurityBootstrap;

$configuration = new DefaultApplicationConfiguration($settings);
$kernel = new Kernel([], [], AppModeEnum::PROD);
OAuth2ClientBootstrap::register($kernel, $configuration, [OAuth2KeycloakProviderPlugin::class]);
// Register the Security facade when the application uses Micro Security.
SecurityBootstrap::register($kernel, $configuration);
$kernel->run();
$provider = $kernel->container()->get(Oauth2ClientFacadeInterface::class)->getProvider('portal');
```

For a standalone installation, omit `SecurityBootstrap::register()`. The built-in decoder then verifies the `jwt` field. Registering Security routes verification through the default provider of `SecurityFacadeInterface`. Both decoders reject expired tokens and invalid signatures.

## Integration tests

Check out `plugin-oauth2-client`, `plugin-oauth2-keycloak`, and `plugin-security` in sibling directories. The integration application installs those local packages alongside Micro 1.7.0. Run these commands from the Keycloak repository root on PHP 8.4.

```sh
composer --working-dir=integration install
composer --working-dir=integration show 'micro/*'
composer --working-dir=integration check-platform-reqs
composer --working-dir=integration test
```
