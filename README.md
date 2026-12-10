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

## Подключение к Micro 1.7

На ядре 1.7.0 зарегистрируйте адаптер через клиент перед компиляцией контейнера. Массив `$settings` содержит параметры OAuth2 для имени `portal`, адрес сервера, realm и параметры проверки JWT. Ядру нужен доступный для записи каталог `var/proxy`.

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
// Для приложения с установленным Security добавьте и эту регистрацию.
SecurityBootstrap::register($kernel, $configuration);
$kernel->run();
$provider = $kernel->container()->get(Oauth2ClientFacadeInterface::class)->getProvider('portal');
```

При самостоятельной установке пропустите строку `SecurityBootstrap::register()`. Адаптер проверит поле `jwt` встроенным декодером. При регистрации Security он использует провайдер по умолчанию из `SecurityFacadeInterface`. В обеих конфигурациях ошибка подписи или истёкший срок действия прерывают чтение профиля.

## Совместная проверка

Разместите проверяемые версии `plugin-oauth2-client`, `plugin-oauth2-keycloak` и `plugin-security` в соседних каталогах. Тестовое приложение использует локальные версии трёх пакетов и ядро 1.7.0. Из корня этого репозитория выполните команды на PHP 8.4.

```sh
composer --working-dir=integration install
composer --working-dir=integration show 'micro/*'
composer --working-dir=integration check-platform-reqs
composer --working-dir=integration test
```
