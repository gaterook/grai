package com.gaterook.connectors.support;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SecretKeyNamesTest {

  @ParameterizedTest
  @ValueSource(strings = {"password", "dbPassword", "DB_PASS", "smtp-pass", "db_pwd", "passphrase", "webhook_secret",
      "client_secret", "githubToken", "access_token", "Authorization", "Proxy-Authorization", "Set-Cookie",
      "privateKey", "private_key", "SecretString", "SecretAccessKey", "secretKey", "connectionString",
      "db.connection_string", "authString", "credential", "smtp_credentials", "storageAccountKey", "s3AccessKey",
      "jwt_signing_key", "client-key", "x-api-key", "authKey"})
  void keysThatNameASecret(String key) {
    assertThat(SecretKeyNames.matches(key)).as(key).isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"user", "compass", "secretName", "tokenCount", "max_tokens", "nextPageToken",
      "next_token", "continuationToken", "AccessKeyId", "AccessKeyMetadata", "CookieBehavior", "apiKeySource",
      "authorizationType", "credentialsCount", "keyVaultUrl", "bypass"})
  void keysThatDont(String key) {
    assertThat(SecretKeyNames.matches(key)).as(key).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"credentials", "awsCredentials", "credential"})
  void aGroupOfCredentialsIsSecretAsATextButNotAsAWhole(String key) {
    assertThat(SecretKeyNames.matches(key)).as(key).isTrue();
    assertThat(SecretKeyNames.matchesAll(key)).as(key).isFalse();
    assertThat(SecretKeyNames.matchesAll("client_secret")).isTrue();
  }
}
